/*******************************************************************************
 * Retroshare events service                                                   *
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright (C) 2019-2020  Gioacchino Mazzurco <gio@retroshare.cc>             *
 * Copyright (C) 2019-2020  Retroshare Team <contact@retroshare.cc>            *
 *                                                                             *
 * This program is free software: you can redistribute it and/or modify        *
 * it under the terms of the GNU Lesser General Public License as              *
 * published by the Free Software Foundation, either version 3 of the          *
 * License, or (at your option) any later version.                             *
 *                                                                             *
 * This program is distributed in the hope that it will be useful,             *
 * but WITHOUT ANY WARRANTY; without even the implied warranty of              *
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the                *
 * GNU Lesser General Public License for more details.                         *
 *                                                                             *
 * You should have received a copy of the GNU Lesser General Public License    *
 * along with this program. If not, see <https://www.gnu.org/licenses/>.       *
 *                                                                             *
 *******************************************************************************/

#include <atomic>
#include <chrono>
#include <cstdint>
#include <cstdlib>
#include <string>
#include <thread>
#ifdef __GNUC__
#	include <cxxabi.h>
#endif

#include "services/rseventsservice.h"


/*extern*/ RsEvents* rsEvents = nullptr;

RsEvent::~RsEvent() = default;
RsEvents::~RsEvents() = default;

/*static*/ const RsEventsErrorCategory RsEventsErrorCategory::instance;

std::error_condition RsEventsErrorCategory::default_error_condition(int ev)
const noexcept
{
	switch(static_cast<RsEventsErrorNum>(ev))
	{
	case RsEventsErrorNum::INVALID_HANDLER_ID: // [[fallthrough]];
	case RsEventsErrorNum::NULL_EVENT_POINTER: // [[fallthrough]];
	case RsEventsErrorNum::EVENT_TYPE_UNDEFINED: // [[fallthrough]];
	case RsEventsErrorNum::EVENT_TYPE_OUT_OF_RANGE:
		return std::errc::invalid_argument;
	default:
		return std::error_condition(ev, *this);
	}
}

std::error_condition RsEventsService::isEventTypeInvalid(RsEventType eventType)
{
	if(eventType == RsEventType::__NONE)
		return RsEventsErrorNum::EVENT_TYPE_UNDEFINED;

	if( eventType < RsEventType::__NONE ||
            static_cast<uint32_t>(eventType) >= mHandlerMaps.size() )
		return RsEventsErrorNum::EVENT_TYPE_OUT_OF_RANGE;

	return std::error_condition();
}

std::error_condition RsEventsService::isEventInvalid(
        std::shared_ptr<const RsEvent> event)
{
	if(!event) return RsEventsErrorNum::NULL_EVENT_POINTER;
	return isEventTypeInvalid(event->mType);
}

std::error_condition RsEventsService::postEvent(
        std::shared_ptr<const RsEvent> event )
{
	if(std::error_condition ec = isEventInvalid(event)) return ec;

	RS_STACK_MUTEX(mEventQueueMtx);
	mEventQueue.push_back(event);
	return std::error_condition();
}

std::error_condition RsEventsService::sendEvent(
        std::shared_ptr<const RsEvent> event )
{
	if(std::error_condition ec = isEventInvalid(event)) return ec;
	handleEvent(event);
	return std::error_condition();
}

RsEventsHandlerId_t RsEventsService::generateUniqueHandlerId()
{
	RS_STACK_MUTEX(mHandlerMapMtx);
	return generateUniqueHandlerId_unlocked();
}

RsEventType RsEventsService::getDynamicEventType(const std::string& unique_service_identifier)
{
    RS_STACK_MUTEX(mHandlerMapMtx);

    auto it = mRegisteredExtraEventTypes.find(unique_service_identifier);

    if(it == mRegisteredExtraEventTypes.end())
    {
        mRegisteredExtraEventTypes[unique_service_identifier] = static_cast<RsEventType>(mHandlerMaps.size());
        mHandlerMaps.emplace_back();

        it = mRegisteredExtraEventTypes.find(unique_service_identifier);

        RsInfo() << "Registered new dynamic event Type " << (int)it->second << " for service \"" << unique_service_identifier << "\"" << std::endl;
    }

    return it->second;
}

RsEventsHandlerId_t RsEventsService::generateUniqueHandlerId_unlocked()
{
	if(++mLastHandlerId) return mLastHandlerId; // Avoid 0 after overflow
	return 1;
}

std::error_condition RsEventsService::registerEventsHandler(
        std::function<void(std::shared_ptr<const RsEvent>)> multiCallback,
        RsEventsHandlerId_t& hId, RsEventType eventType )
{
	RS_STACK_MUTEX(mHandlerMapMtx);

	if(eventType != RsEventType::__NONE)
		if(std::error_condition ec = isEventTypeInvalid(eventType))
			return ec;

    if(hId > mLastHandlerId)
    {
        print_stacktrace();
        RsErr() << "You are probably using an uninitialized handler ID, which is not permitted. Allocating a new one" ;
        hId=0;
    }

    if(!hId)
        hId = generateUniqueHandlerId_unlocked();
    else
    {
        /* A non-zero hId is a legitimate, documented use case: the caller may
         * provide an id previously obtained from generateUniqueHandlerId() (see
         * registerEventsHandler() doc in rsevents.h). This is exactly what the
         * JSON API event-stream wrapper does, because its SSE callbacks capture
         * the id in order to unregister themselves later. Only a hId that is
         * actually already registered is a true override worth reporting. */
        bool alreadyRegistered = false;
        for(const auto& handlerMap : mHandlerMaps)
            if(handlerMap.find(hId) != handlerMap.end())
            {
                alreadyRegistered = true;
                break;
            }

        if(alreadyRegistered)
        {
            print_stacktrace();
            RsWarn() << "Overriding an existing event handler ID with a new callback. This is very unexpected. Make sure you know what you are doing." ;
        }
    }

	auto handler = std::make_shared<Handler>();
	handler->id = hId;
	handler->callbackType = &multiCallback.target_type();
	handler->callback = std::move(multiCallback);
	mHandlerMaps[static_cast<std::size_t>(eventType)][hId] = std::move(handler);
	return std::error_condition();
}

namespace {
/* Handlers running on the current thread, innermost first (sendEvent() can
 * nest). Lets unregisterEventsHandler() skip waiting on itself when a callback
 * unregisters its own handler. */
struct RunningHandler
{
	explicit RunningHandler(const void* h): handler(h), prev(top) { top = this; }
	~RunningHandler() { top = prev; }

	const void* handler;
	RunningHandler* prev;
	static thread_local RunningHandler* top;
};
thread_local RunningHandler* RunningHandler::top = nullptr;

/* Timing lines, always on: a callback running longer than SLOW_HANDLER_MS, and
 * an unregisterEventsHandler() waiting longer than SLOW_UNREGISTER_MS for a
 * dispatch that runs the handler on another thread (plus one line per second
 * while it waits). */
constexpr int64_t SLOW_HANDLER_MS = 200;
constexpr int64_t SLOW_UNREGISTER_MS = 20;

std::string callbackName(const std::type_info* t)
{
	if(!t) return "?";
#ifdef __GNUC__
	int status = 0;
	char* demangled = abi::__cxa_demangle(t->name(), nullptr, nullptr, &status);
	if(demangled && status == 0)
	{
		std::string name(demangled);
		free(demangled);
		return name;
	}
	free(demangled);
#endif
	return t->name();
}

int64_t msSince(std::chrono::steady_clock::time_point start)
{
	return std::chrono::duration_cast<std::chrono::milliseconds>(
	            std::chrono::steady_clock::now() - start ).count();
}

/* The callbacks running now, for a stall watchdog that takes the stack of the
 * thread of a slow one: one slot per thread that dispatches events, read by
 * rs_events_running_callbacks() at the end of this file. Each slot is a
 * seqlock: its sequence number is odd while it is written. */
struct CallbackSlot
{
	std::atomic<uint64_t> thread {0};   ///< native thread id, 0: free slot
	std::atomic<uint64_t> seq {0};
	std::atomic<uint64_t> handler {0};
	std::atomic<int> eventType {-1};
	std::atomic<int64_t> startNs {0};   ///< steady_clock; 0: no callback running
};

constexpr int CALLBACK_SLOTS = 16;
CallbackSlot callbackSlots[CALLBACK_SLOTS];

uint64_t nativeThreadId(); // at the end of this file

int64_t steadyNs()
{
	return std::chrono::duration_cast<std::chrono::nanoseconds>(
	            std::chrono::steady_clock::now().time_since_epoch() ).count();
}

/// The slot of this thread, taken at its first callback; null if all are taken
CallbackSlot* myCallbackSlot()
{
	static thread_local bool looked = false;
	static thread_local CallbackSlot* mine = nullptr;
	if(looked) return mine;
	looked = true;
	const uint64_t me = nativeThreadId();
	for(CallbackSlot& slot: callbackSlots)
	{
		uint64_t none = 0;
		if(slot.thread.compare_exchange_strong(none, me))
		{
			mine = &slot;
			break;
		}
	}
	return mine;
}

/// Shows a callback in the slot of its thread, then the outer one again
/// (sendEvent() from inside a callback) when it returns
class PublishedCallback
{
public:
	PublishedCallback(uint64_t handler, int eventType) : mSlot(myCallbackSlot())
	{
		if(!mSlot) return;
		mOuterHandler = mSlot->handler.load(std::memory_order_relaxed);
		mOuterType = mSlot->eventType.load(std::memory_order_relaxed);
		mOuterStart = mSlot->startNs.load(std::memory_order_relaxed);
		write(handler, eventType, steadyNs());
	}

	~PublishedCallback()
	{
		if(mSlot) write(mOuterHandler, mOuterType, mOuterStart);
	}

private:
	void write(uint64_t handler, int eventType, int64_t startNs)
	{
		const uint64_t seq = mSlot->seq.load(std::memory_order_relaxed);
		mSlot->seq.store(seq + 1, std::memory_order_relaxed);
		std::atomic_thread_fence(std::memory_order_release);
		mSlot->handler.store(handler, std::memory_order_relaxed);
		mSlot->eventType.store(eventType, std::memory_order_relaxed);
		mSlot->startNs.store(startNs, std::memory_order_relaxed);
		mSlot->seq.store(seq + 2, std::memory_order_release);
	}

	CallbackSlot* mSlot;
	uint64_t mOuterHandler = 0;
	int mOuterType = -1;
	int64_t mOuterStart = 0;
};
}

std::error_condition RsEventsService::unregisterEventsHandler(
        RsEventsHandlerId_t hId )
{
	std::shared_ptr<Handler> removed;
	{
		RS_STACK_MUTEX(mHandlerMapMtx);

		for(auto& handlerMap: mHandlerMaps)
		{
			auto it = handlerMap.find(hId);
			if(it != handlerMap.end())
			{
				removed = std::move(it->second);
				handlerMap.erase(it);
				break;
			}
		}
	}

	if(!removed) return RsEventsErrorNum::INVALID_HANDLER_ID;

	/* No future dispatch can pick it up anymore, but one snapshotted before
	 * the erase may still be running it: wait for that so a caller
	 * unregistering from its destructor can then be destroyed safely. */
	waitNotRunning(*removed);
	return std::error_condition();
}

void RsEventsService::waitNotRunning(const Handler& h)
{
	unsigned onThisThread = 0;
	for(auto* r = RunningHandler::top; r; r = r->prev)
		if(r->handler == &h) ++onThisThread;

	auto done = [&]{ return h.inFlight.load() <= onThisThread; };
	if(done()) return;

	/* Waiters counter first, so releaseHandler() either sees it or we see its
	 * decrement (both are seq_cst) */
	++mUnregisterWaiters;
	const int busyType = h.runningEventType.load();
	const auto start = std::chrono::steady_clock::now();
	{
		std::unique_lock<std::mutex> lock(mUnregisterMtx);
		while(!mUnregisterCv.wait_for(lock, std::chrono::seconds(1), done))
			RsWarn() << "RSEVENTS: unregister of handler " << h.id << " ("
			         << callbackName(h.callbackType) << ") still waiting after "
			         << msSince(start) << " ms in thread " << pthread_self()
			         << ", handler running event type "
			         << h.runningEventType.load();
	}
	--mUnregisterWaiters;

	const int64_t waited = msSince(start);
	if(waited >= SLOW_UNREGISTER_MS)
		RsWarn() << "RSEVENTS: unregister of handler " << h.id << " ("
		         << callbackName(h.callbackType) << ") waited " << waited
		         << " ms in thread " << pthread_self()
		         << " for a dispatch of event type " << busyType;
}

void RsEventsService::releaseHandler(Handler& h)
{
	--h.inFlight;
	if(mUnregisterWaiters.load())
	{
		std::lock_guard<std::mutex> lock(mUnregisterMtx);
		mUnregisterCv.notify_all();
	}
}

void RsEventsService::threadTick()
{
	auto nextRunAt = std::chrono::system_clock::now() +
	        std::chrono::milliseconds(200);

	std::shared_ptr<const RsEvent> eventPtr(nullptr);
	size_t futureEventsCounter = 0;

dispatchEventFromQueueLock:
	mEventQueueMtx.lock();
	if(mEventQueue.size() > futureEventsCounter)
	{
		eventPtr = mEventQueue.front();
		mEventQueue.pop_front();

		if(eventPtr->mTimePoint >= nextRunAt)
		{
			mEventQueue.push_back(eventPtr);
			++futureEventsCounter;
		}
	}
	mEventQueueMtx.unlock();

	if(eventPtr)
	{
		/* It is relevant that this stays out of mEventQueueMtx */
		handleEvent(eventPtr);
		eventPtr = nullptr; // ensure refcounter is decremented before sleep
		goto dispatchEventFromQueueLock;
	}

	std::this_thread::sleep_until(nextRunAt);
}

void RsEventsService::handleEvent(std::shared_ptr<const RsEvent> event)
{
	if(std::error_condition ec = isEventInvalid(event))
	{
		RsErr() << __PRETTY_FUNCTION__ << " " << ec << std::endl;
		print_stacktrace();
		return;
	}

	/* Snapshot the handlers and mark them in flight under mHandlerMapMtx, so
	 * unregisterEventsHandler() either erases a handler before it is
	 * snapshotted or sees it in flight and waits. Callbacks run with no lock
	 * held so they may send events or unregister themselves. */
	std::vector<std::shared_ptr<Handler>> handlers;
	{
		RS_STACK_MUTEX(mHandlerMapMtx);

		auto& typed = mHandlerMaps[static_cast<std::size_t>(event->mType)];
		// Clients registered with __NONE expect all events
		auto& all = mHandlerMaps[static_cast<std::size_t>(RsEventType::__NONE)];

		handlers.reserve(typed.size() + all.size());
		for(auto* handlerMap: {&typed, &all})
			for(auto& it: *handlerMap)
			{
				++it.second->inFlight;
				handlers.push_back(it.second);
			}
	}

	size_t next = 0;
	try
	{
		for(; next < handlers.size(); ++next)
		{
			{
				Handler& h = *handlers[next];
				RunningHandler running(&h);
				PublishedCallback published(h.id, static_cast<int>(event->mType));
				h.runningEventType = static_cast<int>(event->mType);
				const auto start = std::chrono::steady_clock::now();
				h.callback(event);
				const int64_t took = msSince(start);
				h.runningEventType = -1;
				if(took >= SLOW_HANDLER_MS)
					RsWarn() << "RSEVENTS: handler " << h.id << " ("
					         << callbackName(h.callbackType) << ") took " << took
					         << " ms on event type "
					         << static_cast<int>(event->mType) << " in thread "
					         << pthread_self();
			}
			releaseHandler(*handlers[next]);
		}
	}
	catch(...)
	{
		// Or a later unregister of one of them would wait forever
		for(; next < handlers.size(); ++next) releaseHandler(*handlers[next]);
		throw;
	}
}

/** For the stall watchdog of the GUI, a probe, not an API: the event callbacks
 * running now. For each, at most @p max: the native id of its thread (Windows
 * thread id, Linux tid), the handler id, the event type, how long it has run
 * in ms, and a number that changes at each callback (to look at one run once).
 * Returns the number of entries. Plain C, so that a caller can look it up at
 * run time and do without it in a build that lacks it. */
extern "C"
#if defined(__GNUC__) && !defined(_WIN32)
__attribute__((visibility("default")))
#endif
int rs_events_running_callbacks( uint64_t* threads, uint64_t* handlers,
                                 int* eventTypes, int64_t* runningMs,
                                 uint64_t* runs, int max )
{
	const int64_t now = steadyNs();
	int count = 0;
	for(CallbackSlot& slot: callbackSlots)
	{
		if(count >= max) break;
		const uint64_t thread = slot.thread.load(std::memory_order_relaxed);
		if(!thread) continue;

		const uint64_t seq = slot.seq.load(std::memory_order_acquire);
		if(seq & 1) continue; // being written
		const uint64_t handler = slot.handler.load(std::memory_order_relaxed);
		const int eventType = slot.eventType.load(std::memory_order_relaxed);
		const int64_t start = slot.startNs.load(std::memory_order_relaxed);
		std::atomic_thread_fence(std::memory_order_acquire);
		if(slot.seq.load(std::memory_order_relaxed) != seq || !start) continue;

		threads[count] = thread;
		handlers[count] = handler;
		eventTypes[count] = eventType;
		runningMs[count] = (now - start) / 1000000;
		runs[count] = seq;
		++count;
	}
	return count;
}

/* Last in the file: <windows.h> brings macros that no code below can meet. */
#ifdef _WIN32
#	ifndef NOMINMAX
#		define NOMINMAX
#	endif
#	ifndef WIN32_LEAN_AND_MEAN
#		define WIN32_LEAN_AND_MEAN
#	endif
#	include <windows.h>
#elif defined(__linux__)
#	include <sys/syscall.h>
#	include <unistd.h>
#else
#	include <pthread.h>
#endif

namespace {
uint64_t nativeThreadId()
{
#ifdef _WIN32
	return GetCurrentThreadId();
#elif defined(__linux__)
	return static_cast<uint64_t>(syscall(SYS_gettid));
#elif defined(__APPLE__)
	uint64_t id = 0;
	pthread_threadid_np(nullptr, &id);
	return id;
#else
	return (uint64_t)(uintptr_t) pthread_self();
#endif
}
}
