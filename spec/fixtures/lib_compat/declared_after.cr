# Another shard binds the same symbols after jose has loaded, with plain
# `Void*` handles and without guards of its own. Its declarations must
# match the signatures jose already gave those symbols.
require "../../../src/jose"

lib LibCrypto
  fun bn_new = BN_new : Void*
  fun bn_free = BN_free(a : Void*)
  fun ec_key_get0_group = EC_KEY_get0_group(key : Void*) : Void*
  fun ec_point_new = EC_POINT_new(group : Void*) : Void*
  fun evp_pkey_free = EVP_PKEY_free(pkey : Void*)
  fun evp_pkey_ctx_new = EVP_PKEY_CTX_new(pkey : Void*, e : Void*) : Void*
  fun other_bn_ctx_free = BN_CTX_free(ctx : Void*)
end

require "./exercise"
