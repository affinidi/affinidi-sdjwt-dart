import 'dart:convert';
import 'dart:io';

import 'package:selective_disclosure_jwt/selective_disclosure_jwt.dart';
import 'package:test/test.dart';

Map<String, dynamic> kbPayload(SdJwt presented) {
  final kb = presented.serialized.split('~').last.split('.')[1];
  return jsonDecode(utf8.decode(base64Url.decode(base64Url.normalize(kb))));
}

void main() {
  final handler = SdJwtHandlerV1();
  final issuerSigner = SDKeySigner(SdPrivateKey(
      File('test/resources/ecdsa_sdjwt_test_private_key.pem')
          .readAsStringSync(),
      SdJwtSignAlgorithm.es256));
  final issuerVerifier = SDKeyVerifier(SdPublicKey(
      File('test/resources/ecdsa_sdjwt_test_public_key.pem').readAsStringSync(),
      SdJwtSignAlgorithm.es256));
  final holderSigner = SDKeySigner(SdPrivateKey(
      File('test/resources/ecdsa_sdjwt_test_holder_private_key.pem')
          .readAsStringSync(),
      SdJwtSignAlgorithm.es256));
  final holderPublic = SdPublicKey(
      File('test/resources/ecdsa_sdjwt_test_holder_public_key.pem')
          .readAsStringSync(),
      SdJwtSignAlgorithm.es256);

  Future<SdJwt> issue({Map<String, dynamic>? cnf}) async {
    final sdJwt = await handler.sign(
      claims: {'given_name': 'Wei', if (cnf != null) 'cnf': cnf},
      disclosureFrame: {
        '_sd': ['given_name']
      },
      signer: issuerSigner,
      holderPublicKey: cnf == null ? holderPublic : null,
    );
    return handler.decodeAndVerify(
        sdJwtToken: sdJwt.serialized, verifier: issuerVerifier);
  }

  group('KB-JWT nonce (RFC 9901 §4.3)', () {
    test('uses the verifier nonce when given', () async {
      final sdJwt = await issue();
      final presented = await handler.present(
        sdJwt: sdJwt,
        disclosuresToKeep: sdJwt.disclosures,
        presentWithKbJwtInput: PresentWithKbJwtInput(
            'https://verifier.example', holderSigner, holderPublic,
            nonce: 'n-0S6_WzA2Mj'),
      );
      final kb = kbPayload(presented);
      expect(kb['nonce'], 'n-0S6_WzA2Mj');
      expect(kb['aud'], 'https://verifier.example');
    });

    test('keeps a random nonce when none is given', () async {
      final sdJwt = await issue();
      final input = PresentWithKbJwtInput('aud', holderSigner, holderPublic);
      final a = kbPayload(await handler.present(
          sdJwt: sdJwt,
          disclosuresToKeep: sdJwt.disclosures,
          presentWithKbJwtInput: input));
      final b = kbPayload(await handler.present(
          sdJwt: sdJwt,
          disclosuresToKeep: sdJwt.disclosures,
          presentWithKbJwtInput: input));
      expect(a['nonce'], isA<String>());
      expect(a['nonce'], isNot(b['nonce']));
    });

    test('refuses an empty nonce', () async {
      final sdJwt = await issue();
      expect(
          () => handler.present(
              sdJwt: sdJwt,
              disclosuresToKeep: sdJwt.disclosures,
              presentWithKbJwtInput: PresentWithKbJwtInput(
                  'aud', holderSigner, holderPublic,
                  nonce: '')),
          throwsException);
    });
  });

  group('cnf matches the holder key as a key, not as JSON text', () {
    final jwk = holderPublic.toJson();

    test('member order and optional members do not matter', () async {
      final sdJwt = await issue(cnf: {
        'jwk': {
          'y': jwk['y'],
          'x': jwk['x'],
          'kid': 'holder-1',
          'crv': jwk['crv'],
          'kty': jwk['kty'],
        }
      });
      final presented = await handler.present(
        sdJwt: sdJwt,
        disclosuresToKeep: sdJwt.disclosures,
        presentWithKbJwtInput: PresentWithKbJwtInput(
            'aud', holderSigner, holderPublic,
            nonce: 'n'),
      );
      expect(kbPayload(presented)['nonce'], 'n');
    });

    test('a different key is still refused', () async {
      final sdJwt = await issue(cnf: {
        'jwk': {...jwk, 'x': jwk['y'], 'y': jwk['x']}
      });
      expect(
          () => handler.present(
              sdJwt: sdJwt,
              disclosuresToKeep: sdJwt.disclosures,
              presentWithKbJwtInput:
                  PresentWithKbJwtInput('aud', holderSigner, holderPublic)),
          throwsException);
    });

    test('a missing cnf is still refused', () async {
      final sdJwt = handler.decodeAndVerify(
          sdJwtToken: (await handler.sign(claims: {
            'given_name': 'Wei'
          }, disclosureFrame: {
            '_sd': ['given_name']
          }, signer: issuerSigner))
              .serialized,
          verifier: issuerVerifier);
      expect(
          () => handler.present(
              sdJwt: sdJwt,
              disclosuresToKeep: sdJwt.disclosures,
              presentWithKbJwtInput:
                  PresentWithKbJwtInput('aud', holderSigner, holderPublic)),
          throwsException);
    });
  });
}
