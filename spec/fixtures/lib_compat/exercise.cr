# Drives every binding in `src/jose/openssl_ext.cr`, so that compiling a
# fixture type-checks each call against whichever declaration won.
ec_key = Jose::JWK::ECKey.generate(Jose::JWK::Curve::P256)
ec_jws = Jose::JWS.sign("payload", Jose::JWS::Algorithm::ES256, ec_key)
Jose::JWS.verify(ec_jws, ec_key.public_key)
jwe = Jose::JWE.encrypt("secret", ec_key.public_key)
Jose::JWE.decrypt(jwe, ec_key)
rsa_key = Jose::JWK::RSAKey.generate(2048)
rsa_jws = Jose::JWS.sign("payload", Jose::JWS::Algorithm::RS256, rsa_key)
Jose::JWS.verify(rsa_jws, rsa_key.public_key)
