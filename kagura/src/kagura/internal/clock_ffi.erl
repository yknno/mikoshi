-module(clock_ffi).

-export([monotonic_ms/0,
         new_atomic_flag/0,
         set_atomic_flag/1,
         get_atomic_flag/1,
         parent_pid/0,
         unique_int/0]).

monotonic_ms() ->
    erlang:monotonic_time(millisecond).

new_atomic_flag() ->
    atomics:new(1, [{signed, false}]).

set_atomic_flag(Ref) ->
    ok = atomics:put(Ref, 1, 1),
    nil.

get_atomic_flag(Ref) ->
    case atomics:get(Ref, 1) of
        0 -> false;
        _ -> true
    end.

parent_pid() ->
    case erlang:get('$ancestors') of
        [Pid | _] when is_pid(Pid) -> {ok, Pid};
        [Name | _] when is_atom(Name) ->
            case erlang:whereis(Name) of
                Pid when is_pid(Pid) -> {ok, Pid};
                _ -> {error, nil}
            end;
        _ -> {error, nil}
    end.

unique_int() ->
    erlang:unique_integer([monotonic, positive]).
