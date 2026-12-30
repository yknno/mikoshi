-module(pg_bridge_ffi).

-export([ensure_scope/1,
         join/3,
         leave/3,
         get_members/2,
         send_wakeup/2]).

ensure_scope(Scope) when is_atom(Scope) ->
    case whereis(Scope) of
        undefined ->
            case pg:start(Scope) of
                {ok, _Pid} -> {ok, nil};
                {error, {already_started, _Pid}} -> {ok, nil};
                {error, Reason} ->
                    {error, iolist_to_binary(io_lib:format("~p", [Reason]))}
            end;
        _Pid ->
            {ok, nil}
    end.

join(Scope, Group, Pid) when is_atom(Scope), is_pid(Pid) ->
    {ok, nil} = ensure_scope(Scope),
    ok = pg:join(Scope, Group, Pid),
    nil.

leave(Scope, Group, Pid) when is_atom(Scope), is_pid(Pid) ->
    case whereis(Scope) of
        undefined -> nil;
        _ ->
            _ = pg:leave(Scope, Group, Pid),
            nil
    end.

get_members(Scope, Group) when is_atom(Scope) ->
    case whereis(Scope) of
        undefined -> [];
        _ -> pg:get_members(Scope, Group)
    end.

send_wakeup(Pid, TopicBin) when is_pid(Pid), is_binary(TopicBin) ->
    Pid ! {kagura_pg_wakeup, TopicBin},
    nil.
