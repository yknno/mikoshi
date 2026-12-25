-module(kukuri_crypto_ffi).

-export([
    sha256/1,
    secure_equal/2,
    random_bytes/1,
    aead_encrypt/4,
    aead_decrypt/5,
    generate_es256_keypair/0,
    sign_es256/2,
    verify_es256/4
]).

-include_lib("public_key/include/public_key.hrl").

sha256(Bin) when is_binary(Bin) ->
    crypto:hash(sha256, Bin).

secure_equal(A, B) when is_binary(A), is_binary(B) ->
    case byte_size(A) =:= byte_size(B) of
        true -> crypto:hash_equals(A, B);
        false -> false
    end.

random_bytes(N) when is_integer(N), N >= 0 ->
    crypto:strong_rand_bytes(N).

aead_encrypt(Key, Iv, Plaintext, Aad)
  when byte_size(Key) =:= 32,
       byte_size(Iv) =:= 12,
       is_binary(Plaintext),
       is_binary(Aad) ->
    {Ciphertext, Tag} = crypto:crypto_one_time_aead(
        aes_256_gcm, Key, Iv, Plaintext, Aad, 16, true
    ),
    {ok, {Ciphertext, Tag}};
aead_encrypt(_, _, _, _) ->
    {error, <<"invalid key or iv length for aes-256-gcm">>}.

aead_decrypt(Key, Iv, Ciphertext, Tag, Aad)
  when byte_size(Key) =:= 32,
       byte_size(Iv) =:= 12,
       byte_size(Tag) =:= 16,
       is_binary(Ciphertext),
       is_binary(Aad) ->
    case crypto:crypto_one_time_aead(
        aes_256_gcm, Key, Iv, Ciphertext, Aad, Tag, false
    ) of
        error -> {error, <<"aead authentication failed">>};
        Plaintext when is_binary(Plaintext) -> {ok, Plaintext}
    end;
aead_decrypt(_, _, _, _, _) ->
    {error, <<"invalid key, iv, or tag length for aes-256-gcm">>}.

generate_es256_keypair() ->
    {Pub, Priv} = crypto:generate_key(ecdh, secp256r1),
    <<4, X:32/binary, Y:32/binary>> = Pub,
    {Priv, X, Y}.

%% Signs Message with P-256 / SHA-256 and converts ASN.1 DER to RFC 7515
%% fixed-length 64-byte raw IEEE P1363 format (R || S, 32-byte big-endian each).
sign_es256(PrivateKey, Message) when is_binary(PrivateKey), is_binary(Message) ->
    Der = crypto:sign(ecdsa, sha256, Message, [PrivateKey, secp256r1]),
    #'ECDSA-Sig-Value'{r = R, s = S} = public_key:der_decode('ECDSA-Sig-Value', Der),
    RBin = pad_left_32(binary:encode_unsigned(R, big)),
    SBin = pad_left_32(binary:encode_unsigned(S, big)),
    <<RBin/binary, SBin/binary>>.

%% Verifies a 64-byte raw IEEE P1363 ES256 signature by encoding back to ASN.1 DER.
verify_es256(PubX, PubY, Message, RawSig)
  when byte_size(PubX) =:= 32,
       byte_size(PubY) =:= 32,
       is_binary(Message),
       byte_size(RawSig) =:= 64 ->
    <<RBin:32/binary, SBin:32/binary>> = RawSig,
    R = binary:decode_unsigned(RBin, big),
    S = binary:decode_unsigned(SBin, big),
    Der = public_key:der_encode('ECDSA-Sig-Value', #'ECDSA-Sig-Value'{r = R, s = S}),
    Pub = <<4, PubX/binary, PubY/binary>>,
    crypto:verify(ecdsa, sha256, Message, Der, [Pub, secp256r1]);
verify_es256(_, _, _, _) ->
    false.

pad_left_32(Bin) when byte_size(Bin) =:= 32 ->
    Bin;
pad_left_32(Bin) when byte_size(Bin) < 32 ->
    PadLen = 32 - byte_size(Bin),
    <<0:(PadLen * 8), Bin/binary>>.
