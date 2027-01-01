-module(log_redaction_ffi).

-export([install/0, filter/2]).

-define(FILTER_ID, kukuri_password_redaction).
-define(REDACTED, <<"[REDACTED]">>).

%% Installs a primary logger filter so that no handler ever sees database
%% passwords. `pgo` and `pg_listener` keep their connection config (including
%% the plaintext password) in process state, and OTP dumps that state into
%% crash/supervisor reports whenever a connection drops. Idempotent.
-spec install() -> nil.
install() ->
    case logger:add_primary_filter(?FILTER_ID, {fun ?MODULE:filter/2, []}) of
        ok -> nil;
        {error, {already_exist, ?FILTER_ID}} -> nil
    end.

%% `logger` removes a filter that crashes, so fail closed by dropping the
%% message body instead of letting an exception escape.
-spec filter(logger:log_event(), term()) -> logger:log_event().
filter(Event = #{msg := Msg}, _Extra) ->
    try
        Event#{msg := redact_msg(Msg)}
    catch
        _:_ -> Event#{msg := {string, "log message dropped: redaction failed"}}
    end.

redact_msg({report, Report}) -> {report, redact(Report)};
redact_msg({string, _} = Msg) -> Msg;
redact_msg({Format, Args}) -> {Format, redact(Args)}.

redact(Map) when is_map(Map) ->
    maps:map(
        fun(Key, Value) ->
            case is_secret_key(Key) of
                true -> ?REDACTED;
                false -> redact(Value)
            end
        end,
        Map
    );
redact({peppered_secrets, _, _, _, _}) ->
    {peppered_secrets, ?REDACTED, ?REDACTED, ?REDACTED, ?REDACTED};
redact({rewrap_keys_config, DbConfig, _, _}) ->
    {rewrap_keys_config, redact(DbConfig), ?REDACTED, ?REDACTED};
redact({database_config, _, PoolSize, ConnectTimeoutMs, AutoMigrate}) ->
    {database_config, ?REDACTED, PoolSize, ConnectTimeoutMs, AutoMigrate};
redact({bearer_credential, _, Scopes}) ->
    {bearer_credential, ?REDACTED, redact(Scopes)};
redact({onboarding_ticket, Id, _}) ->
    {onboarding_ticket, Id, ?REDACTED};
redact({login_attempt_cookie, Id, _}) ->
    {login_attempt_cookie, Id, ?REDACTED};
redact({login_state_token, Id, _}) ->
    {login_state_token, Id, ?REDACTED};
redact({flow_browser_cookie, Id, _}) ->
    {flow_browser_cookie, Id, ?REDACTED};
redact({session_cookie, Id, _}) ->
    {session_cookie, Id, ?REDACTED};
redact({consent_csrf_token, Id, _}) ->
    {consent_csrf_token, Id, ?REDACTED};
redact({yata_config, Origin, BasePath, Cid, _, Cb, Portal, Endpoints}) ->
    {yata_config, Origin, BasePath, Cid, ?REDACTED, Cb, Portal, Endpoints};
redact({mikoshi_config, Kukuri, Cid, _, Endpoints, Aud, _, PortalCid, PortalRedir}) ->
    {mikoshi_config, redact(Kukuri), Cid, ?REDACTED, Endpoints, Aud, ?REDACTED, PortalCid, PortalRedir};
redact({Key, Value}) ->
    case is_secret_key(Key) of
        true -> {Key, ?REDACTED};
        false -> {redact(Key), redact(Value)}
    end;
redact(Tuple) when is_tuple(Tuple) ->
    list_to_tuple(redact(tuple_to_list(Tuple)));
%% Cons-wise so that improper lists are preserved.
redact([Head | Tail]) ->
    [redact(Head) | redact(Tail)];
redact(Term) ->
    Term.

is_secret_key(password) -> true;
is_secret_key("password") -> true;
is_secret_key(<<"password">>) -> true;
is_secret_key(key_encryption_key) -> true;
is_secret_key("key_encryption_key") -> true;
is_secret_key(<<"key_encryption_key">>) -> true;
is_secret_key(previous_key_encryption_keys) -> true;
is_secret_key("previous_key_encryption_keys") -> true;
is_secret_key(<<"previous_key_encryption_keys">>) -> true;
is_secret_key(current_client_secret_pepper) -> true;
is_secret_key("current_client_secret_pepper") -> true;
is_secret_key(<<"current_client_secret_pepper">>) -> true;
is_secret_key(previous_client_secret_peppers) -> true;
is_secret_key("previous_client_secret_peppers") -> true;
is_secret_key(<<"previous_client_secret_peppers">>) -> true;
is_secret_key(client_secret) -> true;
is_secret_key("client_secret") -> true;
is_secret_key(<<"client_secret">>) -> true;
is_secret_key(google_client_secret) -> true;
is_secret_key("google_client_secret") -> true;
is_secret_key(<<"google_client_secret">>) -> true;
is_secret_key(operator_bearer_token) -> true;
is_secret_key("operator_bearer_token") -> true;
is_secret_key(<<"operator_bearer_token">>) -> true;
is_secret_key(id_token) -> true;
is_secret_key("id_token") -> true;
is_secret_key(<<"id_token">>) -> true;
is_secret_key(code_verifier) -> true;
is_secret_key("code_verifier") -> true;
is_secret_key(<<"code_verifier">>) -> true;
is_secret_key(invitation_token) -> true;
is_secret_key("invitation_token") -> true;
is_secret_key(<<"invitation_token">>) -> true;
is_secret_key(onboarding_ticket) -> true;
is_secret_key("onboarding_ticket") -> true;
is_secret_key(<<"onboarding_ticket">>) -> true;
is_secret_key(ticket) -> true;
is_secret_key("ticket") -> true;
is_secret_key(<<"ticket">>) -> true;
is_secret_key(ticket_secret) -> true;
is_secret_key("ticket_secret") -> true;
is_secret_key(<<"ticket_secret">>) -> true;
is_secret_key(cookie_secret) -> true;
is_secret_key("cookie_secret") -> true;
is_secret_key(<<"cookie_secret">>) -> true;
is_secret_key(access_token) -> true;
is_secret_key("access_token") -> true;
is_secret_key(<<"access_token">>) -> true;
is_secret_key(refresh_token) -> true;
is_secret_key("refresh_token") -> true;
is_secret_key(<<"refresh_token">>) -> true;
is_secret_key(_) -> false.
