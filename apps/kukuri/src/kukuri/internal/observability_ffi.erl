-module(observability_ffi).

-export([new_counters/1, add_counter/3, get_counter/2, monotonic_ms/0, unix_ms/0, emit_stdout_async/1, flush_stdout/0, configure_otp_logger/2, restore_otp_logger/1, format/2, check_config/1]).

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

check_config(_Config) ->
    ok.

%% Formats Erlang/OTP logger events as single-line NDJSON matching kukuri's
%% structured log schema. Passwords are already masked upstream by
%% `log_redaction_ffi` primary filter.
format(LogEvent, _Config) ->
    try
        Meta = maps:get(meta, LogEvent, #{}),
        TsMs = case maps:get(time, Meta, undefined) of
            T when is_integer(T) -> T div 1000;
            _ -> erlang:system_time(millisecond)
        end,
        LevelBin = otp_level_bin(maps:get(level, LogEvent, info)),
        FmtCfg = #{
            single_line => true,
            legacy_header => false,
            template => [msg],
            max_size => 2048
        },
        RawMsg = logger_formatter:format(LogEvent, FmtCfg),
        MsgBin = safe_utf8_bin(RawMsg),
        Base = #{
            <<"ts_ms">> => TsMs,
            <<"level">> => LevelBin,
            <<"event">> => <<"otp_log">>,
            <<"message">> => MsgBin
        },
        WithDomain = case maps:get(domain, Meta, []) of
            Domain when is_list(Domain), Domain =/= [] ->
                case lists:all(fun is_atom/1, Domain) of
                    true ->
                        Joined = iolist_to_binary(
                            lists:join(<<".">>, [atom_to_binary(D, utf8) || D <- Domain])
                        ),
                        Base#{<<"domain">> => Joined};
                    false ->
                        Base
                end;
            _ ->
                Base
        end,
        Map = case maps:get(mfa, Meta, undefined) of
            {M, F, A} when is_atom(M), is_atom(F), is_integer(A), A >= 0 ->
                MfaBin = iolist_to_binary([
                    atom_to_binary(M, utf8),
                    <<":">>,
                    atom_to_binary(F, utf8),
                    <<"/">>,
                    integer_to_binary(A)
                ]),
                WithDomain#{<<"mfa">> => MfaBin};
            _ ->
                WithDomain
        end,
        [json:encode(Map), $\n]
    catch
        _:_ ->
            <<"{\"ts_ms\":0,\"level\":\"error\",\"event\":\"otp_log\",\"message\":\"format_failed\"}\n">>
    end.

configure_otp_logger(Format, Level) ->
    case logger:get_handler_config(default) of
        {ok, HandlerCfg} ->
            PrevLevel = maps:get(level, HandlerCfg, all),
            PrevFormatter = maps:get(formatter, HandlerCfg, {logger_formatter, #{}}),
            TargetLevel = case Format of
                no_log_format -> none;
                json_log_format -> gleam_level_to_otp(Level)
            end,
            _ = logger:update_handler_config(default, #{
                level => TargetLevel,
                formatter => {?MODULE, #{}}
            }),
            {restore, PrevLevel, PrevFormatter};
        {error, _} ->
            no_restore
    end.

restore_otp_logger(no_restore) ->
    nil;
restore_otp_logger({restore, PrevLevel, PrevFormatter}) ->
    _ = logger:update_handler_config(default, #{
        level => PrevLevel,
        formatter => PrevFormatter
    }),
    nil.

gleam_level_to_otp(debug_level) -> debug;
gleam_level_to_otp(info_level) -> info;
gleam_level_to_otp(warn_level) -> warning;
gleam_level_to_otp(error_level) -> error.

otp_level_bin(emergency) -> <<"error">>;
otp_level_bin(alert) -> <<"error">>;
otp_level_bin(critical) -> <<"error">>;
otp_level_bin(error) -> <<"error">>;
otp_level_bin(warning) -> <<"warn">>;
otp_level_bin(notice) -> <<"info">>;
otp_level_bin(info) -> <<"info">>;
otp_level_bin(debug) -> <<"debug">>;
otp_level_bin(_) -> <<"info">>.

safe_utf8_bin(Chars) ->
    case unicode:characters_to_binary(Chars, utf8, utf8) of
        Bin when is_binary(Bin) -> Bin;
        {error, Good, _} when is_binary(Good) -> Good;
        {incomplete, Good, _} when is_binary(Good) -> Good;
        _ -> <<"non_utf8_log_message">>
    end.


