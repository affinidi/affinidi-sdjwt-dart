import 'dart:convert';
import 'dart:typed_data';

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
      final holderJwk = _cnfExtractor.execute(input.holderPublicKey!)['jwk']
          as Map<String, dynamic>;
      if (!isPublicAsymmetricJwk(holderJwk)) {
        throw Exception(
            'The holder key must be a public EC, OKP or RSA key: symmetric and private keys cannot be used for key binding');
      }

      final issuedCnf = sdJwt.claims['cnf'];
      if (issuedCnf is! Map || !sameJwkKey(holderJwk, issuedCnf['jwk'])) {
        throw Exception(
            '`cnf` is invalid or missing in issuerToken, it must match holder public key');
      }
    }

    return (sdJwt.serialized, sdJwt.claims);
  }
}

/// The members that identify a public key of each type (RFC 7638 §3.2).
const _identifyingMembers = {
  'EC': ['crv', 'kty', 'x', 'y'],
  'OKP': ['crv', 'kty', 'x'],
  'RSA': ['e', 'kty', 'n'],
};

/// Whether [jwk] is a public EC, OKP or RSA key, without private key
/// material (`d`).
///
/// @internal
bool isPublicAsymmetricJwk(Map<dynamic, dynamic> jwk) =>
    _identifyingMembers.containsKey(jwk['kty']) && !jwk.containsKey('d');

/// Whether two JWKs are the same public key: the members RFC 7638 uses for
/// the thumbprint must match. Member order, `kid`, `alg`, `use` and other
/// optional members do not matter, so a `cnf` written by another issuer
/// library still matches the holder's key.
///
/// EC coordinates and RSA values are compared as numbers. RFC 7518 §6.2.1.2
/// requires full-length coordinates, but some libraries, this one included,
/// drop leading zero bytes.
///
/// A symmetric key, or a JWK carrying private key material, never matches.
///
/// @internal
bool sameJwkKey(Map<String, dynamic> holderJwk, Object? issuedJwk) {
  if (issuedJwk is! Map ||
      !isPublicAsymmetricJwk(holderJwk) ||
      !isPublicAsymmetricJwk(issuedJwk)) {
    return false;
  }

  final keyType = holderJwk['kty'];
  for (final member in _identifyingMembers[keyType]!) {
    final holderValue = holderJwk[member];
    final issuedValue = issuedJwk[member];
    if (holderValue is! String || holderValue.isEmpty) return false;
    if (issuedValue is! String || issuedValue.isEmpty) return false;

    final isNumber =
        keyType != 'OKP' && const {'x', 'y', 'n', 'e'}.contains(member);
    final matches = isNumber
        ? _sameNumber(holderValue, issuedValue)
        : holderValue == issuedValue;
    if (!matches) return false;
  }
  return true;
}

/// Whether two base64url values hold the same unsigned big-endian number.
/// A value that is not valid base64url matches nothing.
bool _sameNumber(String holderValue, String issuedValue) {
  final Uint8List holderBytes;
  final Uint8List issuedBytes;
  try {
    holderBytes = _withoutLeadingZeros(holderValue);
    issuedBytes = _withoutLeadingZeros(issuedValue);
  } on FormatException {
    return false;
  }

  if (holderBytes.length != issuedBytes.length) return false;
  for (var index = 0; index < holderBytes.length; index++) {
    if (holderBytes[index] != issuedBytes[index]) return false;
  }
  return true;
}

Uint8List _withoutLeadingZeros(String value) {
  final bytes = base64Url.decode(base64Url.normalize(value));
  final start = bytes.indexWhere((byte) => byte != 0);
  return start < 0 ? Uint8List(0) : Uint8List.sublistView(bytes, start);
}
