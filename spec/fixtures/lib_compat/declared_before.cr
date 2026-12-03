# Another shard binds some of the same symbols before jose loads, with
# plain `Void*` handles. Jose must reuse its aliases, funs and constants
# rather than declare them a second time.
lib LibCrypto
  alias Bignum = Void*
  alias EvpPKey = Void*

  fun bn_new = BN_new : Void*
  fun bn_free = BN_free(a : Void*)
  fun ec_key_get0_group = EC_KEY_get0_group(key : Void*) : Void*
  fun ec_point_new = EC_POINT_new(group : Void*) : Void*
  fun evp_pkey_free = EVP_PKEY_free(pkey : Void*)
  fun evp_pkey_ctx_new = EVP_PKEY_CTX_new(pkey : Void*, e : Void*) : Void*
  fun other_bn_ctx_free = BN_CTX_free(ctx : Void*)

  NID_X9_62_PRIME256V1 = 415
end

require "../../../src/jose"
require "./exercise"
