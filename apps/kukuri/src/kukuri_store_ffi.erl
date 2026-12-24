-module(kukuri_store_ffi).

-export([
    start_state/1,
    begin_tx/1,
    tx_get/2,
    tx_set/3,
    tx_commit/2,
    tx_rollback/2,
    cell_new/1,
    cell_get/1,
    cell_update/2
]).

%% Starts a linked Erlang process owning a serialized transactional state.
start_state(Initial) ->
    spawn_link(fun() -> idle_loop(Initial) end).

idle_loop(State) ->
    receive
        {begin_tx, From, Ref} ->
            MonRef = erlang:monitor(process, From),
            From ! {tx_begun, Ref},
            tx_loop(State, State, Ref, MonRef)
    end.

tx_loop(CommittedState, WorkingState, OwnerRef, MonRef) ->
    receive
        {tx_get, From, OwnerRef} ->
            From ! {tx_state, OwnerRef, WorkingState},
            tx_loop(CommittedState, WorkingState, OwnerRef, MonRef);
        {tx_set, From, OwnerRef, NewWorkingState} ->
            From ! {tx_ok, OwnerRef},
            tx_loop(CommittedState, NewWorkingState, OwnerRef, MonRef);
        {tx_commit, From, OwnerRef} ->
            erlang:demonitor(MonRef, [flush]),
            From ! {tx_ok, OwnerRef},
            idle_loop(WorkingState);
        {tx_rollback, From, OwnerRef} ->
            erlang:demonitor(MonRef, [flush]),
            From ! {tx_ok, OwnerRef},
            idle_loop(CommittedState);
        {'DOWN', MonRef, process, _, _Reason} ->
            idle_loop(CommittedState)
    end.

begin_tx(Pid) ->
    Ref = make_ref(),
    Pid ! {begin_tx, self(), Ref},
    receive
        {tx_begun, Ref} -> Ref
    end.

tx_get(Pid, Ref) ->
    Pid ! {tx_get, self(), Ref},
    receive
        {tx_state, Ref, WorkingState} -> WorkingState
    end.

tx_set(Pid, Ref, NewWorkingState) ->
    Pid ! {tx_set, self(), Ref, NewWorkingState},
    receive
        {tx_ok, Ref} -> nil
    end.

tx_commit(Pid, Ref) ->
    Pid ! {tx_commit, self(), Ref},
    receive
        {tx_ok, Ref} -> nil
    end.

tx_rollback(Pid, Ref) ->
    Pid ! {tx_rollback, self(), Ref},
    receive
        {tx_ok, Ref} -> nil
    end.

%% Simple process-backed mutable cell used for FakeClock in tests.
cell_new(Initial) ->
    spawn_link(fun() -> cell_loop(Initial) end).

cell_loop(Val) ->
    receive
        {get, From, Ref} ->
            From ! {val, Ref, Val},
            cell_loop(Val);
        {update, From, Ref, Fun} ->
            Next = Fun(Val),
            From ! {val, Ref, Next},
            cell_loop(Next)
    end.

cell_get(Pid) ->
    Ref = make_ref(),
    Pid ! {get, self(), Ref},
    receive
        {val, Ref, Val} -> Val
    end.

cell_update(Pid, Fun) ->
    Ref = make_ref(),
    Pid ! {update, self(), Ref, Fun},
    receive
        {val, Ref, Next} -> Next
    end.
