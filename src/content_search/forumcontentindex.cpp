/*******************************************************************************
 * RetroShare full text indexing and search implementation based on SQLite FTS *
 *                                                                             *
 * Copyright (C) 2018-2021  Gioacchino Mazzurco <gio@retroshare.cc>            *
 * Copyright (C) 2026  jolavillette                                            *
 *                                                                             *
 * This program is free software: you can redistribute it and/or modify        *
 * it under the terms of the GNU Affero General Public License version 3 as    *
 * published by the Free Software Foundation.                                  *
 *                                                                             *
 * This program is distributed in the hope that it will be useful,             *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the               *
 * GNU Affero General Public License for more details.                         *
 *                                                                             *
 * You should have received a copy of the GNU Affero General Public License    *
 * along with this program. If not, see <https://www.gnu.org/licenses/>.       *
 *                                                                             *
 *******************************************************************************/

#include "content_search/forumcontentindex.hpp"
#include "content_search/htmltext.hpp"
#include "retroshare/rsinit.h"
#include "util/retrodb.h"
#include "util/rsdebug.h"
#include "util/rsurl.h"

#include <algorithm>
#include <chrono>
#include <filesystem>

namespace
{
/* Bump when the table definitions change: the tables are then dropped,
 * re-created and filled again from the GXS database.
 * 1: FTS4, unicode61 tokenizer, newest first.
 * 2: whole posts extracted from their HTML, whatever their number of tags.
 * 3: forum_index_docs, the forum of every row. */
constexpr int FORUM_INDEX_SCHEMA_VERSION = 3;

/* Columns, in this order:
 *  0 group_id   forum id
 *  1 msg_id     post id, empty for the row describing the forum itself
 *  2 title      forum name or post title
 *  3 content    forum description or post body, HTML stripped
 *  4 publish_ts publish time, used to sort the results
 * Only title and content are tokenized. */
constexpr int CONTENT_COLUMN = 3;

const char* const CREATE_TABLE_SQL =
        "CREATE VIRTUAL TABLE forum_index USING fts4("
        "group_id, msg_id, title, content, publish_ts, "
        "notindexed=group_id, notindexed=msg_id, notindexed=publish_ts, "
        "tokenize=unicode61 \"remove_diacritics=1\", prefix=\"2,3\");";

/* The forum of every row of forum_index, by docid. FTS does not index
 * group_id, and a WHERE on it reads every row of the index with its content:
 * removing one forum took about a minute on a big profile, with the index
 * mutex held. This table finds the rows of a forum through its index. */
const char* const CREATE_DOCS_TABLE_SQL =
        "CREATE TABLE forum_index_docs("
        "docid INTEGER PRIMARY KEY, group_id TEXT NOT NULL);";
const char* const CREATE_DOCS_INDEX_SQL =
        "CREATE INDEX forum_index_docs_group ON forum_index_docs(group_id);";

/* Rows removed per step when a forum leaves the index, the mutex released
 * between two steps: removing a row from FTS reads and tokenizes its content
 * again, so a big forum takes seconds and a search must not wait for all of
 * it. */
constexpr size_t FORUM_REMOVAL_BATCH = 200;

/* User input is reduced to plain words before reaching the FTS query parser,
 * so FTS operators and syntax errors can not come from it, not even from the
 * distant peers whose turtle search requests land here. */
constexpr size_t MAX_QUERY_WORDS = 16;
constexpr size_t MAX_WORD_BYTES = 64;

/// RAII wrapper around a prepared statement
struct Statement
{
	Statement(sqlite3* db, const std::string& sql) : mDb(db), mStmt(nullptr)
	{
		if(sqlite3_prepare_v2(db, sql.c_str(), -1, &mStmt, nullptr)
		        != SQLITE_OK)
		{
			RsErr() << "ForumContentIndex: cannot prepare \"" << sql << "\": "
			        << sqlite3_errmsg(db);
			mStmt = nullptr;
		}
	}
	~Statement() { if(mStmt) sqlite3_finalize(mStmt); }

	Statement(const Statement&) = delete;
	Statement& operator=(const Statement&) = delete;

	bool ok() const { return mStmt != nullptr; }

	void bindText(int i, const std::string& s)
	{ sqlite3_bind_text(mStmt, i, s.c_str(), static_cast<int>(s.size()),
		                SQLITE_TRANSIENT); }
	void bindInt64(int i, int64_t v) { sqlite3_bind_int64(mStmt, i, v); }

	/// @return SQLITE_ROW, SQLITE_DONE or an error code (already logged)
	int step()
	{
		int rc = sqlite3_step(mStmt);
		if(rc != SQLITE_ROW && rc != SQLITE_DONE)
			RsErr() << "ForumContentIndex: query failed: " << rc << " "
			        << sqlite3_errmsg(mDb);
		return rc;
	}

	std::string columnText(int i)
	{
		auto t = reinterpret_cast<const char*>(sqlite3_column_text(mStmt, i));
		return t ? std::string(t) : std::string();
	}
	int64_t columnInt64(int i) { return sqlite3_column_int64(mStmt, i); }

	/// Ready to run again, the bindings are kept until bound again
	void reset() { sqlite3_reset(mStmt); }

private:
	sqlite3* mDb;
	sqlite3_stmt* mStmt;
};
}

ForumContentIndex::ForumContentIndex(
        const std::string& dbPath, const std::string& dbKey ) :
    mDbPath(dbPath), mDbKey(dbKey), mIndexMtx("ForumContentIndex"),
    mUsable(false), mNeedsFullReindex(false)
{
	RS_STACK_MUTEX(mIndexMtx);
	const auto start = std::chrono::steady_clock::now();
	removeOldIndexes();
	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
	            std::chrono::steady_clock::now() - start ).count();
	if(ms >= 500)
		RsInfo() << "ForumContentIndex: old indexes checked in " << ms << " ms";
	openDatabase();
}

void ForumContentIndex::removeOldIndexes()
{
	/* Indexes of former versions, next to this one: the SQLite file of the
	 * "deep" index and the Xapian database before it. Nothing to migrate, the
	 * new index is filled from the GXS database. */
	namespace fs = std::filesystem;
	std::error_code ec;
	const fs::path dir = fs::u8path(mDbPath).parent_path();

	for(const char* old : { "deep_forum_index.db", "deep_forum_index_xapian_db" })
		if(fs::exists(dir / old, ec) && fs::remove_all(dir / old, ec) > 0)
			RsInfo() << "ForumContentIndex: removed the old index " << old;
}

ForumContentIndex::~ForumContentIndex()
{
	RS_STACK_MUTEX(mIndexMtx);
	if(mDb) mDb->closeDb();
}

bool ForumContentIndex::exec(const char* sql)
{
	char* err = nullptr;
	if(sqlite3_exec(mDb->getSqlHandle(), sql, nullptr, nullptr, &err)
	        == SQLITE_OK)
		return true;

	RsErr() << "ForumContentIndex: \"" << sql << "\" failed: "
	        << (err ? err : "unknown error");
	sqlite3_free(err);
	return false;
}

void ForumContentIndex::useWriteAheadLog()
{
	/* With the default rollback journal a commit syncs the journal and the
	 * file to the disk: each post indexed took 0.9 s to commit on a hard disk
	 * (morkitu), under mIndexMtx and in the forums service tick. In WAL mode
	 * with synchronous=NORMAL a commit only appends to the -wal file; the
	 * disk is synced at checkpoints, every 1000 pages. The file stays
	 * consistent after a power loss, which may lose the last commits: those
	 * posts are then missing from the search results until the next full
	 * re-index. journal_size_limit cuts the -wal file back after a
	 * checkpoint, as a full re-index fills it with the whole index. */
	std::string mode;
	{
		Statement wal(mDb->getSqlHandle(), "PRAGMA journal_mode = WAL;");
		if(wal.ok() && wal.step() == SQLITE_ROW) mode = wal.columnText(0);
	}
	if(mode != "wal")
		RsWarn() << "ForumContentIndex: journal mode \"" << mode
		         << "\" instead of wal, each commit syncs the disk";

	exec("PRAGMA synchronous = NORMAL;");
	exec("PRAGMA journal_size_limit = 16777216;");
}

std::error_condition ForumContentIndex::openDatabase()
{
	/* The steps of the opening are logged when it takes 500 ms or more: it
	 * runs on the startup path, under mIndexMtx. */
	using Clock = std::chrono::steady_clock;
	const auto start = Clock::now();
	auto last = start;
	std::string steps;
	auto lap = [&last, &steps](const char* name)
	{
		const auto now = Clock::now();
		steps += std::string(steps.empty() ? "" : ", ") + name + " " +
		        std::to_string( std::chrono::duration_cast<
		                        std::chrono::milliseconds>(now - last).count() )
		        + " ms";
		last = now;
	};
	std::error_code walError;
	const auto walSize = std::filesystem::file_size(
	            std::filesystem::u8path(mDbPath + "-wal"), walError );

	auto open = [this, &lap]()
	{
		mDb = std::make_unique<RetroDb>(
		            mDbPath, RetroDb::OPEN_READWRITE_CREATE, mDbKey );
		lap("SQLCipher open");
		if(mDb->isOpen())
		{
			useWriteAheadLog();
			lap("journal mode");
			return true;
		}

		RsErr() << "ForumContentIndex: cannot open " << mDbPath
		        << ", forum content search disabled";
		mDb.reset();
		return false;
	};
	if(!open()) return std::errc::io_error;

	int version = -1;
	{
		Statement st(mDb->getSqlHandle(), "PRAGMA user_version;");
		if(st.ok() && st.step() == SQLITE_ROW)
			version = static_cast<int>(st.columnInt64(0));
	}
	lap("user_version");

	/* The version is written only once a full re-index has completed, so an
	 * interrupted re-index is started again from scratch at next startup. */
	if(version != FORUM_INDEX_SCHEMA_VERSION)
	{
		RsInfo() << "ForumContentIndex: creating the forum index (schema "
		         << version << " -> " << FORUM_INDEX_SCHEMA_VERSION << ")";

		/* The index is filled again from the GXS database anyway, so a new
		 * file replaces the old one. Dropping the old tables instead rewrites
		 * the encrypted file page by page, and this runs on the startup path:
		 * 66 s for 15000 posts. The DROPs below are left for a file that could
		 * not be removed. */
		mDb.reset();
		namespace fs = std::filesystem;
		std::error_code ec;
		fs::remove(fs::u8path(mDbPath), ec);
		if(ec)
			RsWarn() << "ForumContentIndex: cannot remove " << mDbPath << ": "
			         << ec.message() << ", the old index is dropped instead";
		else for(const char* suffix : { "-journal", "-wal", "-shm" })
			fs::remove(fs::u8path(mDbPath + suffix), ec);
		if(!open()) return std::errc::io_error;

		if( !exec("DROP TABLE IF EXISTS forum_index;") ||
		        !exec("DROP TABLE IF EXISTS forum_index_docs;") ||
		        !exec(CREATE_TABLE_SQL) || !exec(CREATE_DOCS_TABLE_SQL) ||
		        !exec(CREATE_DOCS_INDEX_SQL) )
		{
			RsErr() << "ForumContentIndex: the SQLite library has no usable "
			        << "FTS4 support, forum content search disabled";
			return std::errc::function_not_supported;
		}
		mNeedsFullReindex = true;
		lap("new index");
	}

	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
	            Clock::now() - start ).count();
	if(ms >= 500)
		RsInfo() << "ForumContentIndex: index opened in " << ms << " ms ("
		         << steps << "), -wal file found at start: "
		         << (walError ? std::string("none")
		                      : std::to_string(walSize) + " bytes");

	mUsable = true;
	return std::error_condition();
}

bool ForumContentIndex::needsFullReindex() const
{
	RS_STACK_MUTEX(mIndexMtx);
	return mUsable && mNeedsFullReindex;
}

/*static*/ std::string ForumContentIndex::buildMatchExpression(
        const std::string& queryStr, bool contentOnly )
{
	/* A word is a run of ASCII letters and digits or of non ASCII bytes, so
	 * UTF-8 text (accents, cyrillic...) is kept whole and left to the
	 * unicode61 tokenizer. Everything else separates words. Every word is
	 * matched as a prefix; FTS4 ANDs space separated terms. A column filter
	 * only accepts a bare term (content:"word*" matches nothing), bare terms
	 * are safe here as words carry no FTS syntax character. */
	std::vector<std::string> words;
	std::string cur;

	auto flush = [&]()
	{
		if(!cur.empty() && words.size() < MAX_QUERY_WORDS)
			words.push_back(cur.substr(0, MAX_WORD_BYTES));
		cur.clear();
	};

	for(unsigned char c : queryStr)
	{
		if( (c >= '0' && c <= '9') || (c >= 'a' && c <= 'z') ||
		        (c >= 'A' && c <= 'Z') || c >= 0x80 )
			cur += static_cast<char>(c);
		else flush();
	}
	flush();

	/* A one letter word of one or two bytes is matched exactly, not as a
	 * prefix. The prefix indexes cover 2 and 3 bytes of the token after
	 * diacritics removal, so "a*" and "é*" (stored as "e") scan every term of
	 * the index: 0.7 s on 100000 posts with a warm cache, against 0 ms exact,
	 * with the index mutex held, and any distant peer can send such a query.
	 * A single CJK character (3 bytes) is served by the index and keeps its
	 * prefix, which is how it finds the longer words that start with it. */
	auto shortSingleLetter = [](const std::string& w)
	{
		size_t letters = 0;
		for(unsigned char c : w) if((c & 0xC0) != 0x80) ++letters;
		return letters == 1 && w.size() <= 2;
	};

	std::string expr;
	for(const auto& w : words)
	{
		const char* star = shortSingleLetter(w) ? "" : "*";
		if(!expr.empty()) expr += ' ';
		if(contentOnly) expr += "content:" + w + star;
		else expr += '"' + w + star + '"';
	}
	return expr;
}

std::error_condition ForumContentIndex::search(
        const std::string& queryStr,
        std::vector<ForumContentSearchResult>& results, uint32_t maxResults,
        const RsGxsGroupId& forumId )
{
	results.clear();

	const std::string match =
	        buildMatchExpression(queryStr, !forumId.isNull());
	if(match.empty()) return std::error_condition();

	std::string sql =
	        "SELECT group_id, msg_id, snippet(forum_index, '<b>', '</b>', "
	        "'...', " + std::to_string(CONTENT_COLUMN) + ", 32) "
	        "FROM forum_index WHERE forum_index MATCH ?1";
	if(!forumId.isNull()) sql += " AND group_id = ?2 AND msg_id <> ''";
	sql += " ORDER BY CAST(publish_ts AS INTEGER) DESC LIMIT ?3;";

	RS_STACK_MUTEX(mIndexMtx);
	if(!mUsable) return std::errc::function_not_supported;

	Statement st(mDb->getSqlHandle(), sql);
	if(!st.ok()) return std::errc::io_error;

	st.bindText(1, match);
	if(!forumId.isNull()) st.bindText(2, forumId.toStdString());
	st.bindInt64(3, maxResults ? static_cast<int64_t>(maxResults) : -1);

	int rc;
	while((rc = st.step()) == SQLITE_ROW)
	{
		const RsGxsGroupId grpId(st.columnText(0));
		const std::string msgIdStr = st.columnText(1);

		ForumContentSearchResult res;
		res.mUrl = msgIdStr.empty() ? forumIndexId(grpId) :
		                              postIndexId(grpId, RsGxsMessageId(msgIdStr));
		res.mWeight = 1.0;
		res.mSnippet = st.columnText(2);
		results.push_back(res);
	}

	if(rc != SQLITE_DONE) return std::errc::io_error;
	return std::error_condition();
}

std::error_condition ForumContentIndex::indexDocument(
        const RsGxsGroupId& grpId, const RsGxsMessageId& msgId,
        const std::string& title, const std::string& content,
        rstime_t publishTs )
{
	RS_STACK_MUTEX(mIndexMtx);
	if(!mUsable) return std::errc::function_not_supported;

	const auto start = std::chrono::steady_clock::now();

	/* FTS tables have no unique constraint: replace by docid, derived from
	 * the ids, so indexing the same forum or post twice keeps a single row. */
	const int64_t id = docId(grpId, msgId);

	/* The three statements share one savepoint: alone, each one was a
	 * transaction of its own, so every post indexed cost three commits and
	 * their writes to the disk (5.4 s under this mutex, in the forums service
	 * tick, on a busy hard disk). A savepoint, not BEGIN: a full re-index
	 * holds the transaction of the connection, and a savepoint nests in it. */
	if(!exec("SAVEPOINT forum_index_document;")) return std::errc::io_error;
	auto undo = [this]()
	{
		exec("ROLLBACK TO forum_index_document;");
		exec("RELEASE forum_index_document;");
		return std::errc::io_error;
	};

	{
		Statement del(mDb->getSqlHandle(),
		              "DELETE FROM forum_index WHERE docid = ?1;");
		if(!del.ok()) return undo();
		del.bindInt64(1, id);
		if(del.step() != SQLITE_DONE) return undo();

		Statement ins(mDb->getSqlHandle(),
		              "INSERT INTO forum_index(docid, group_id, msg_id, title, "
		              "content, publish_ts) VALUES(?1, ?2, ?3, ?4, ?5, ?6);");
		if(!ins.ok()) return undo();
		ins.bindInt64(1, id);
		ins.bindText(2, grpId.toStdString());
		ins.bindText(3, msgId.isNull() ? std::string() : msgId.toStdString());
		ins.bindText(4, title);
		ins.bindText(5, content);
		ins.bindInt64(6, static_cast<int64_t>(publishTs));
		if(ins.step() != SQLITE_DONE) return undo();

		Statement doc(mDb->getSqlHandle(),
		              "INSERT OR REPLACE INTO forum_index_docs(docid, group_id) "
		              "VALUES(?1, ?2);");
		if(!doc.ok()) return undo();
		doc.bindInt64(1, id);
		doc.bindText(2, grpId.toStdString());
		if(doc.step() != SQLITE_DONE) return undo();
	}

	const auto written = std::chrono::steady_clock::now();
	if(!exec("RELEASE forum_index_document;")) return undo();

	const auto end = std::chrono::steady_clock::now();
	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
	            end - start ).count();
	if(ms >= 1000)
		RsInfo() << "ForumContentIndex: document of " << grpId << " indexed in "
		         << ms << " ms, of which "
		         << std::chrono::duration_cast<std::chrono::milliseconds>(
		                end - written ).count()
		         << " ms to commit";

	return std::error_condition();
}

std::error_condition ForumContentIndex::indexForumGroup(
        const RsGxsForumGroup& forum )
{
	if(forum.mMeta.mGroupId.isNull()) return std::errc::invalid_argument;

	return indexDocument(
	            forum.mMeta.mGroupId, RsGxsMessageId(), forum.mMeta.mGroupName,
	            ContentSearch::simpleTextHtmlExtract(forum.mDescription),
	            forum.mMeta.mPublishTs );
}

std::error_condition ForumContentIndex::indexForumPost(const RsGxsForumMsg& post)
{
	if(post.mMeta.mGroupId.isNull() || post.mMeta.mMsgId.isNull())
		return std::errc::invalid_argument;

	return indexDocument(
	            post.mMeta.mGroupId, post.mMeta.mMsgId, post.mMeta.mMsgName,
	            ContentSearch::simpleTextHtmlExtract(post.mMsg),
	            post.mMeta.mPublishTs );
}

std::error_condition ForumContentIndex::removeForumFromIndex(
        const RsGxsGroupId& grpId )
{
	if(grpId.isNull()) return std::errc::invalid_argument;

	const auto start = std::chrono::steady_clock::now();
	std::vector<int64_t> docIds;
	{
		RS_STACK_MUTEX(mIndexMtx);
		if(!mUsable) return std::errc::function_not_supported;

		Statement st(mDb->getSqlHandle(),
		             "SELECT docid FROM forum_index_docs WHERE group_id = ?1;");
		if(!st.ok()) return std::errc::io_error;
		st.bindText(1, grpId.toStdString());

		int rc;
		while((rc = st.step()) == SQLITE_ROW) docIds.push_back(st.columnInt64(0));
		if(rc != SQLITE_DONE) return std::errc::io_error;
	}

	/* A savepoint, not BEGIN: a full re-index may hold the transaction of the
	 * connection, and a savepoint nests in it. */
	for(size_t first = 0; first < docIds.size(); first += FORUM_REMOVAL_BATCH)
	{
		RS_STACK_MUTEX(mIndexMtx);
		if(!mUsable) return std::errc::function_not_supported;

		if(!exec("SAVEPOINT forum_removal;")) return std::errc::io_error;
		auto undo = [this]()
		{
			exec("ROLLBACK TO forum_removal;");
			exec("RELEASE forum_removal;");
			return std::errc::io_error;
		};

		Statement delRow(mDb->getSqlHandle(),
		                 "DELETE FROM forum_index WHERE docid = ?1;");
		Statement delDoc(mDb->getSqlHandle(),
		                 "DELETE FROM forum_index_docs WHERE docid = ?1;");
		if(!delRow.ok() || !delDoc.ok()) return undo();

		const size_t end = std::min(first + FORUM_REMOVAL_BATCH, docIds.size());
		for(size_t i = first; i < end; ++i)
		{
			delRow.bindInt64(1, docIds[i]);
			delDoc.bindInt64(1, docIds[i]);
			if(delRow.step() != SQLITE_DONE || delDoc.step() != SQLITE_DONE)
				return undo();
			delRow.reset();
			delDoc.reset();
		}

		if(!exec("RELEASE forum_removal;")) return undo();
	}

	const auto ms = std::chrono::duration_cast<std::chrono::milliseconds>(
	            std::chrono::steady_clock::now() - start ).count();
	if(ms >= 1000)
		RsInfo() << "ForumContentIndex: forum " << grpId << " removed, "
		         << docIds.size() << " rows in " << ms << " ms";

	return std::error_condition();
}

std::error_condition ForumContentIndex::removeForumPostFromIndex(
        const RsGxsGroupId& grpId, const RsGxsMessageId& msgId )
{
	if(grpId.isNull() || msgId.isNull()) return std::errc::invalid_argument;

	RS_STACK_MUTEX(mIndexMtx);
	if(!mUsable) return std::errc::function_not_supported;

	const int64_t id = docId(grpId, msgId);
	for(const char* sql : { "DELETE FROM forum_index WHERE docid = ?1;",
	                        "DELETE FROM forum_index_docs WHERE docid = ?1;" })
	{
		Statement st(mDb->getSqlHandle(), sql);
		if(!st.ok()) return std::errc::io_error;
		st.bindInt64(1, id);
		if(st.step() != SQLITE_DONE) return std::errc::io_error;
	}

	return std::error_condition();
}

std::error_condition ForumContentIndex::beginFullReindex()
{
	RS_STACK_MUTEX(mIndexMtx);
	if(!mUsable) return std::errc::function_not_supported;

	/* The DELETE and the mark (user_version, stored in the database header)
	 * belong to the transaction: committed only with the new content. One
	 * transaction also keeps the run fast, committing each insert would take
	 * ages on a big profile. The pages freed by the DELETE are reused by the
	 * refill, no VACUUM needed. */
	if(!exec("BEGIN;")) return std::errc::io_error;
	if( !exec("PRAGMA user_version = 0;") || !exec("DELETE FROM forum_index;") ||
	        !exec("DELETE FROM forum_index_docs;") )
	{
		exec("ROLLBACK;");
		return std::errc::io_error;
	}
	return std::error_condition();
}

std::error_condition ForumContentIndex::endFullReindex(bool complete)
{
	RS_STACK_MUTEX(mIndexMtx);
	if(!mUsable) return std::errc::function_not_supported;

	const std::string mark = "PRAGMA user_version = " +
	        std::to_string(complete ? FORUM_INDEX_SCHEMA_VERSION : 0) + ";";
	if(!exec(mark.c_str()) || !exec("COMMIT;"))
	{
		exec("ROLLBACK;");
		return std::errc::io_error;
	}
	mNeedsFullReindex = !complete;
	return std::error_condition();
}

/*static*/ int64_t ForumContentIndex::docId(
        const RsGxsGroupId& grpId, const RsGxsMessageId& msgId )
{
	/* 64 bit FNV-1a: stable across platforms and compilers, which matters as
	 * the value is stored in the database. Kept positive and non zero. */
	uint64_t h = 14695981039346656037ULL;
	auto feed = [&h](const unsigned char* p, size_t n)
	{
		for(size_t i = 0; i < n; ++i) { h ^= p[i]; h *= 1099511628211ULL; }
	};
	feed(grpId.toByteArray(), grpId.SIZE_IN_BYTES);
	if(!msgId.isNull()) feed(msgId.toByteArray(), msgId.SIZE_IN_BYTES);

	h &= 0x7FFFFFFFFFFFFFFFULL;
	return h ? static_cast<int64_t>(h) : 1;
}

/*static*/ std::string ForumContentIndex::forumIndexId(const RsGxsGroupId& grpId)
{
	RsUrl forumIndexId(RsGxsForums::DEFAULT_FORUM_BASE_URL);
	forumIndexId.setQueryKV(
	            RsGxsForums::FORUM_URL_ID_FIELD, grpId.toStdString() );
	return forumIndexId.toString();
}

/*static*/ std::string ForumContentIndex::postIndexId(
        const RsGxsGroupId& grpId, const RsGxsMessageId& msgId )
{
	RsUrl postIndexId(RsGxsForums::DEFAULT_FORUM_BASE_URL);
	postIndexId.setQueryKV(RsGxsForums::FORUM_URL_ID_FIELD, grpId.toStdString());
	postIndexId.setQueryKV(RsGxsForums::FORUM_URL_MSG_ID_FIELD, msgId.toStdString());
	return postIndexId.toString();
}

/*static*/ std::string ForumContentIndex::dbDefaultPath()
{ return RsAccounts::AccountDirectory() + "/forum_content_index.db"; }
