import 'package:selective_disclosure_jwt/src/models/sdjwt.dart';

import '../base/action.dart';
import '../utils/cnf_extractor.dart';

/// Validator for Key Binding JWT signer input.
///
/// This class validates that the input for the KB-JWT signing process is valid,
/// checking that all disclosures to keep are present in the SD-JWT and that
/// the holder public key matches the cnf claim in the SD-JWT.
///
/// @internal
/// This is an internal implementation detail, not intended for direct use by consumers of the package.
class AsyncKbJwtSignerInputValidator
    extends Action<KbJwtSignerInput, (String, Map<String, dynamic>)> {
  /// Extractor for confirmation claims.
  final _cnfExtractor = CnfExtractor();

  @override
  (String, Map<String, dynamic>) execute(KbJwtSignerInput input) {
    final sdJwt = input.sdJwtToken;

    final sdJwtStatus = sdJwt.isVerified;
    if (sdJwtStatus != true) {
      throw Exception(
          'The provided SdJwt must be verified before generating the kbJwt for it');
    }

    // valid for kb-sign
    if (!sdJwt.disclosures.containsAll(input.disclosuresToKeep)) {
      throw Exception(
          "Invalid SD-JWT: not all disclosuresToKeep are in sdJwtWithDisclosure");
    }

    if (input.nonce != null && input.nonce!.isEmpty) {
      throw Exception('The KB-JWT nonce must not be empty');
    }

    if (input.holderPublicKey != null) {
      final cnf = _cnfExtractor.execute(input.holderPublicKey!);
      final issued = sdJwt.claims['cnf'];
      if (issued is! Map ||
          !sameJwkKey(cnf['jwk'] as Map<String, dynamic>, issued['jwk'])) {
        throw Exception(
            '`cnf` is invalid or missing in issuerToken, it must match holder public key');
      }
    }

    return (sdJwt.serialized, sdJwt.claims);
  }
}

/// Whether two JWKs are the same key: the members RFC 7638 uses for the
/// thumbprint must match. Member order, `kid`, `alg`, `use` and other
/// optional members do not matter, so a `cnf` written by another issuer
/// library still matches the holder's key. A JWK carrying private key
/// material (`d`) is never a match: `cnf` and the holder key are public keys.
///
/// @internal
bool sameJwkKey(Map<String, dynamic> a, Object? b) {
  if (b is! Map || a.containsKey('d') || b.containsKey('d')) return false;
  final required = switch (a['kty']) {
    'EC' => const ['crv', 'kty', 'x', 'y'],
    'OKP' => const ['crv', 'kty', 'x'],
    'RSA' => const ['e', 'kty', 'n'],
    _ => null,
  };
  if (required == null) return false;
  for (final m in required) {
    final av = a[m];
    if (av is! String || av.isEmpty || av != b[m]) return false;
  }
  return true;
}
