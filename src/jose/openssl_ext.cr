require "openssl/lib_crypto"

# Extended LibCrypto bindings for EC, ECDSA, ECDH, RSA and AES-GCM
# operations needed by JOSE (RFC 7515-7519).
#
# Crystal stdlib's `OpenSSL` module exposes very little of EC, so we
# bind the relevant `libcrypto` symbols directly here. We rely on
# OpenSSL ≥ 3.0 (validated against 3.6.2 in the test environment).
#
# `LibCrypto` is shared by the standard library and by every shard that
# binds OpenSSL, so these declarations are written to coexist with theirs
# (see https://github.com/crystal-lang/crystal/issues/13472):
#
# - Opaque handles are `alias … = Void*`, not `type … = Void*`. A `type`
#   is a distinct typedef, so a fun declared with it clashes with another
#   declaration of the same C symbol written with `Void*`; an alias is
#   `Void*` itself, so both declarations have the same signature.
# - Every alias, fun and constant is guarded by a macro check and only
#   declared when nothing loaded before this file declares it already:
#   Crystal rejects a second alias or constant of the same name, and a fun
#   redeclared with a different signature, such as one the standard
#   library adds in a later release.
lib LibCrypto
  # EVP_CIPHER, EVP_CIPHER_CTX, EC_KEY, EVP_MD, EVP_MD_CTX are already
  # declared by stdlib, as are evp_md_ctx_new/free, evp_cipher_ctx_new/free,
  # evp_cipherinit_ex, evp_cipherupdate, evp_cipherfinal_ex,
  # evp_sha256/384/512.
  {% unless LibCrypto.has_constant?(:Bignum) %}
    alias Bignum = Void*
  {% end %}
  {% unless LibCrypto.has_constant?(:BignumCtx) %}
    alias BignumCtx = Void*
  {% end %}
  {% unless LibCrypto.has_constant?(:EcGroup) %}
    alias EcGroup = Void*
  {% end %}
  {% unless LibCrypto.has_constant?(:EcPoint) %}
    alias EcPoint = Void*
  {% end %}
  {% unless LibCrypto.has_constant?(:EvpPKey) %}
    alias EvpPKey = Void*
  {% end %}
  {% unless LibCrypto.has_constant?(:EvpPkeyCtx) %}
    alias EvpPkeyCtx = Void*
  {% end %}

  {% unless LibCrypto.has_method?(:ec_key_generate_key) %}
    fun ec_key_generate_key = EC_KEY_generate_key(key : EC_KEY) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:ec_key_get0_private_key) %}
    fun ec_key_get0_private_key = EC_KEY_get0_private_key(key : EC_KEY) : Bignum
  {% end %}
  {% unless LibCrypto.has_method?(:ec_key_get0_public_key) %}
    fun ec_key_get0_public_key = EC_KEY_get0_public_key(key : EC_KEY) : EcPoint
  {% end %}
  {% unless LibCrypto.has_method?(:ec_key_get0_group) %}
    fun ec_key_get0_group = EC_KEY_get0_group(key : EC_KEY) : EcGroup
  {% end %}
  {% unless LibCrypto.has_method?(:ec_key_set_private_key) %}
    fun ec_key_set_private_key = EC_KEY_set_private_key(key : EC_KEY, prv : Bignum) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:ec_key_set_public_key) %}
    fun ec_key_set_public_key = EC_KEY_set_public_key(key : EC_KEY, pub : EcPoint) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:ec_key_check_key) %}
    fun ec_key_check_key = EC_KEY_check_key(key : EC_KEY) : Int
  {% end %}

  {% unless LibCrypto.has_method?(:ec_group_get_degree) %}
    fun ec_group_get_degree = EC_GROUP_get_degree(group : EcGroup) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:ec_group_get_curve_name) %}
    fun ec_group_get_curve_name = EC_GROUP_get_curve_name(group : EcGroup) : Int
  {% end %}

  {% unless LibCrypto.has_method?(:ec_point_new) %}
    fun ec_point_new = EC_POINT_new(group : EcGroup) : EcPoint
  {% end %}
  {% unless LibCrypto.has_method?(:ec_point_free) %}
    fun ec_point_free = EC_POINT_free(point : EcPoint)
  {% end %}
  {% unless LibCrypto.has_method?(:ec_point_set_affine_coordinates) %}
    fun ec_point_set_affine_coordinates = EC_POINT_set_affine_coordinates(group : EcGroup, point : EcPoint, x : Bignum, y : Bignum, ctx : BignumCtx) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:ec_point_get_affine_coordinates) %}
    fun ec_point_get_affine_coordinates = EC_POINT_get_affine_coordinates(group : EcGroup, point : EcPoint, x : Bignum, y : Bignum, ctx : BignumCtx) : Int
  {% end %}

  {% unless LibCrypto.has_method?(:bn_new) %}
    fun bn_new = BN_new : Bignum
  {% end %}
  {% unless LibCrypto.has_method?(:bn_free) %}
    fun bn_free = BN_free(bn : Bignum)
  {% end %}
  {% unless LibCrypto.has_method?(:bn_bin2bn) %}
    fun bn_bin2bn = BN_bin2bn(s : UInt8*, len : Int, ret : Bignum) : Bignum
  {% end %}
  {% unless LibCrypto.has_method?(:bn_bn2bin) %}
    fun bn_bn2bin = BN_bn2bin(a : Bignum, to : UInt8*) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:bn_bn2binpad) %}
    fun bn_bn2binpad = BN_bn2binpad(a : Bignum, to : UInt8*, tolen : Int) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:bn_num_bits) %}
    fun bn_num_bits = BN_num_bits(a : Bignum) : Int
  {% end %}

  {% unless LibCrypto.has_method?(:bn_ctx_new) %}
    fun bn_ctx_new = BN_CTX_new : BignumCtx
  {% end %}
  {% unless LibCrypto.has_method?(:bn_ctx_free) %}
    fun bn_ctx_free = BN_CTX_free(ctx : BignumCtx)
  {% end %}

  {% unless LibCrypto.has_method?(:evp_pkey_new) %}
    fun evp_pkey_new = EVP_PKEY_new : EvpPKey
  {% end %}
  {% unless LibCrypto.has_method?(:evp_pkey_free) %}
    fun evp_pkey_free = EVP_PKEY_free(pkey : EvpPKey)
  {% end %}
  {% unless LibCrypto.has_method?(:evp_pkey_set1_ec_key) %}
    fun evp_pkey_set1_ec_key = EVP_PKEY_set1_EC_KEY(pkey : EvpPKey, key : EC_KEY) : Int
  {% end %}

  {% unless LibCrypto.has_method?(:evp_pkey_ctx_new) %}
    fun evp_pkey_ctx_new = EVP_PKEY_CTX_new(pkey : EvpPKey, e : Void*) : EvpPkeyCtx
  {% end %}
  {% unless LibCrypto.has_method?(:evp_pkey_ctx_free) %}
    fun evp_pkey_ctx_free = EVP_PKEY_CTX_free(ctx : EvpPkeyCtx)
  {% end %}

  {% unless LibCrypto.has_method?(:evp_pkey_derive_init) %}
    fun evp_pkey_derive_init = EVP_PKEY_derive_init(ctx : EvpPkeyCtx) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:evp_pkey_derive_set_peer) %}
    fun evp_pkey_derive_set_peer = EVP_PKEY_derive_set_peer(ctx : EvpPkeyCtx, peer : EvpPKey) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:evp_pkey_derive) %}
    fun evp_pkey_derive = EVP_PKEY_derive(ctx : EvpPkeyCtx, key : UInt8*, keylen : LibC::SizeT*) : Int
  {% end %}

  {% unless LibCrypto.has_method?(:evp_digestsigninit) %}
    fun evp_digestsigninit = EVP_DigestSignInit(ctx : EVP_MD_CTX, pctx : Void*, type : EVP_MD, e : Void*, pkey : EvpPKey) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:evp_digestsign) %}
    fun evp_digestsign = EVP_DigestSign(ctx : EVP_MD_CTX, sigret : UInt8*, siglen : LibC::SizeT*, tbs : UInt8*, tbslen : LibC::SizeT) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:evp_digestverifyinit) %}
    fun evp_digestverifyinit = EVP_DigestVerifyInit(ctx : EVP_MD_CTX, pctx : Void*, type : EVP_MD, e : Void*, pkey : EvpPKey) : Int
  {% end %}
  {% unless LibCrypto.has_method?(:evp_digestverify) %}
    fun evp_digestverify = EVP_DigestVerify(ctx : EVP_MD_CTX, sigret : UInt8*, siglen : LibC::SizeT, tbs : UInt8*, tbslen : LibC::SizeT) : Int
  {% end %}

  # RSA keys are built through the EVP-level DER entry points rather than
  # the low-level `RSA_new` / `RSA_set0_key` family, which OpenSSL 3
  # deprecated. `JWK::RSAKey` serialises its JWK members into
  # SubjectPublicKeyInfo or PKCS#8 and hands the result to these.
  #
  # Both `d2i_*` functions advance the pointer they are given, so callers
  # must pass a pointer to a throwaway copy.
  {% unless LibCrypto.has_method?(:d2i_pubkey) %}
    fun d2i_pubkey = d2i_PUBKEY(a : EvpPKey*, pp : UInt8**, length : Long) : EvpPKey
  {% end %}
  {% unless LibCrypto.has_method?(:d2i_autoprivatekey) %}
    fun d2i_autoprivatekey = d2i_AutoPrivateKey(a : EvpPKey*, pp : UInt8**, length : Long) : EvpPKey
  {% end %}
  {% unless LibCrypto.has_method?(:i2d_privatekey) %}
    fun i2d_privatekey = i2d_PrivateKey(a : EvpPKey, pp : UInt8**) : Int
  {% end %}
  # `EVP_RSA_gen` is a macro in OpenSSL 3, not a symbol; the real entry
  # point is this variadic one, called as (nil, nil, "RSA", size_t bits).
  {% unless LibCrypto.has_method?(:evp_pkey_q_keygen) %}
    fun evp_pkey_q_keygen = EVP_PKEY_Q_keygen(libctx : Void*, propq : UInt8*, type : UInt8*, ...) : EvpPKey
  {% end %}

  {% unless LibCrypto.has_method?(:evp_aes_256_gcm) %}
    fun evp_aes_256_gcm = EVP_aes_256_gcm : EVP_CIPHER
  {% end %}

  # Also declared by stdlib since Crystal 1.22.
  {% unless LibCrypto.has_method?(:evp_cipher_ctx_ctrl) %}
    fun evp_cipher_ctx_ctrl = EVP_CIPHER_CTX_ctrl(ctx : EVP_CIPHER_CTX, type : Int, arg : Int, ptr : Void*) : Int
  {% end %}

  {% unless LibCrypto.has_constant?(:EVP_CTRL_GCM_SET_IVLEN) %}
    EVP_CTRL_GCM_SET_IVLEN = 0x9
  {% end %}
  # Also declared by stdlib since Crystal 1.22.
  {% unless LibCrypto.has_constant?(:EVP_CTRL_GCM_GET_TAG) %}
    EVP_CTRL_GCM_GET_TAG = 0x10
  {% end %}
  {% unless LibCrypto.has_constant?(:EVP_CTRL_GCM_SET_TAG) %}
    EVP_CTRL_GCM_SET_TAG = 0x11
  {% end %}

  {% unless LibCrypto.has_constant?(:NID_X9_62_PRIME256V1) %}
    NID_X9_62_PRIME256V1 = 415
  {% end %}
  {% unless LibCrypto.has_constant?(:NID_SECP384R1) %}
    NID_SECP384R1 = 715
  {% end %}
  {% unless LibCrypto.has_constant?(:NID_SECP521R1) %}
    NID_SECP521R1 = 716
  {% end %}
end
