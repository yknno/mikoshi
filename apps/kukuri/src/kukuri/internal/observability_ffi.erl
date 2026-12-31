-module(observability_ffi).

-export([new_counters/1, add_counter/3, get_counter/2, monotonic_ms/0, unix_ms/0, emit_stdout_async/1, flush_stdout/0]).

-define(LOG_WRITER_NAME, kukuri_json_log_writer).
-define(MAX_LOG_QUEUE_LEN, 1024).

new_counters(Size) ->
    counters:new(Size, [write_concurrency]).

add_counter(Ref, Idx, Delta) ->
    ok = counters:add(Ref, Idx, Delta),
    nil.

get_counter(Ref, Idx) ->
    counters:get(Ref, Idx).

monotonic_ms() ->
    erlang:monotonic_time(millisecond).

unix_ms() ->
    erlang:system_time(millisecond).

%% Non-blocking bounded-mailbox stdout writer so synchronous IO backpressure
%% never stalls actor timers or graceful drain loops. Returns `true` if queued,
%% `false` if dropped due to overload or writer unavailability.
emit_stdout_async(Line) ->
    Pid = ensure_log_writer(),
    case erlang:process_info(Pid, message_queue_len) of
        {message_queue_len, Len} when Len < ?MAX_LOG_QUEUE_LEN ->
            Pid ! {log_line, Line},
            true;
        _ ->
            false
    end.

%% Best-effort bounded flush (500ms) for already-queued log lines on shutdown.
flush_stdout() ->
    case whereis(?LOG_WRITER_NAME) of
        undefined ->
            nil;
        Pid ->
            Ref = make_ref(),
            Mon = erlang:monitor(process, Pid),
            Pid ! {flush, self(), Ref},
            receive
                {flushed, Ref} ->
                    erlang:demonitor(Mon, [flush]),
                    nil;
                {'DOWN', Mon, process, Pid, _} ->
                    nil
            after 500 ->
                erlang:demonitor(Mon, [flush]),
                nil
            end
    end.

ensure_log_writer() ->
    case whereis(?LOG_WRITER_NAME) of
        undefined ->
            Pid = spawn(fun log_writer_loop/0),
            try register(?LOG_WRITER_NAME, Pid) of
                true -> Pid
            catch
                error:badarg ->
                    Pid ! stop,
                    case whereis(?LOG_WRITER_NAME) of
                        Existing when is_pid(Existing) -> Existing;
                        undefined -> ensure_log_writer()
                    end
            end;
        Pid ->
            Pid
    end.

log_writer_loop() ->
    receive
        {log_line, Line} ->
            _ = (try io:put_chars(standard_io, [Line, $\n])
                 catch _:_ -> ok
                 end),
            log_writer_loop();
        {flush, From, Ref} ->
            From ! {flushed, Ref},
            log_writer_loop();
        stop ->
            ok
    end.

