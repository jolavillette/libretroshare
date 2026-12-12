/*******************************************************************************
 *                                                                             *
 * libretroshare: retroshare core library                                      *
 *                                                                             *
 * Copyright (C) 2016-2021  Gioacchino Mazzurco <gio@retroshare.cc>             *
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
#pragma once

// Inspired by: https://codelab.wordpress.com/2014/11/03/how-to-use-standard-output-streams-for-logging-in-android-apps/

#include <stdio.h>
#include <pthread.h>
#include <unistd.h>
#include <fcntl.h>           // for O_NONBLOCK
#include <poll.h>
#include <sys/eventfd.h>
#include <android/log.h>
#include <atomic>
#include <string>

/**
 * On Android stdout and stderr of native code is discarded, instancing this
 * class at the beginning of the main of your program to get them (stdout and
 * stderr) on logcat output.
 */
class AndroidCoutCerrCatcher
{
public:
	AndroidCoutCerrCatcher(const std::string& dTag = "RetroShare",
	                    android_LogPriority stdout_pri = ANDROID_LOG_INFO,
	                    android_LogPriority stderr_pri = ANDROID_LOG_ERROR) :
	    tag(dTag), cout_pri(stdout_pri), cerr_pri(stderr_pri), should_stop(false)
	{
		// make stdout line-buffered
		//setvbuf(stdout, 0, _IOLBF, 0);

		// make stdout and stderr unbuffered
		setvbuf(stdout, 0, _IONBF, 0);
		setvbuf(stderr, 0, _IONBF, 0);

		// create the pipes and redirect stdout and stderr
		pipe2(pout_fd, O_NONBLOCK);
		dup2(pout_fd[1], STDOUT_FILENO);

		pipe2(perr_fd, O_NONBLOCK);
		dup2(perr_fd[1], STDERR_FILENO);

		// wakes the logging thread up when it has to stop
		stop_fd = eventfd(0, EFD_NONBLOCK);

		// spawn the logging thread
		pthread_create(&thr, 0, thread_func, this);
		pthread_setname_np(thr, "rs_log_catcher");
	}

	~AndroidCoutCerrCatcher()
	{
		should_stop = true;
		eventfd_write(stop_fd, 1);
		pthread_join(thr, nullptr);
		close(stop_fd);
	}

private:
	const std::string tag;
	const android_LogPriority cout_pri;
	const android_LogPriority cerr_pri;

	int pout_fd[2];
	int perr_fd[2];
	int stop_fd;
	pthread_t thr;
	std::atomic<bool> should_stop;

	/** Forward to the log every whole line available, keep the rest in buf */
	static void forward(
	        int fd, android_LogPriority prio, const std::string& tag,
	        std::string& buf )
	{
		char chunk[1024];
		for(ssize_t n; (n = read(fd, chunk, sizeof(chunk))) > 0;)
			for(ssize_t k = 0; k < n; ++k)
			{
				buf += chunk[k];
				if(chunk[k] == '\n')
				{
					__android_log_write(prio, tag.c_str(), buf.c_str());
					buf.clear();
				}
			}
	}

	static void* thread_func(void* instance)
	{
		__android_log_write(
		            ANDROID_LOG_INFO, "RetroShare",
		            "Android standard I/O catcher start" );

		AndroidCoutCerrCatcher &i = *static_cast<AndroidCoutCerrCatcher*>(instance);

		std::string out_buf;
		std::string err_buf;

		while (!i.should_stop)
		{
			/* Sleep until something is written: this thread lives as long as
			 * the app, polling would keep the CPU of the phone busy for
			 * nothing. */
			pollfd fds[] = { { i.pout_fd[0], POLLIN, 0 },
			                 { i.perr_fd[0], POLLIN, 0 },
			                 { i.stop_fd,    POLLIN, 0 } };
			poll(fds, 3, -1);

			/* The streams are unbuffered, a line comes in many small writes:
			 * let it complete, so it costs one wake-up instead of one per
			 * write. */
			usleep(10000);

			forward(i.pout_fd[0], i.cout_pri, i.tag, out_buf);
			forward(i.perr_fd[0], i.cerr_pri, i.tag, err_buf);
		}

		__android_log_write(
		            ANDROID_LOG_INFO, "RetroShare",
		            "Android standard I/O catcher stop" );

		return nullptr;
	}
};

