-module(reentrancy_ffi).

-export([new_ref/0,
         acquire/1,
         release/1,
         parent_pid/0]).

new_ref() ->
    erlang:make_ref().

%% Returns true when ownership is acquired for the current process,
%% or false if this Store reference is already active on this process.
acquire(Ref) ->
    Key = {kukuri_store_tx, Ref},
    case erlang:get(Key) of
        true -> false;
        _ ->
            erlang:put(Key, true),
            true
    end.

release(Ref) ->
    Key = {kukuri_store_tx, Ref},
    erlang:erase(Key),
    nil.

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
