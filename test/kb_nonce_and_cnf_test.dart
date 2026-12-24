import 'dart:convert';
import 'dart:io';

import 'package:selective_disclosure_jwt/selective_disclosure_jwt.dart';
import 'package:selective_disclosure_jwt/src/validator/kb_signer_input_validator.dart';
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

  group('cnf with leading zero bytes (RFC 7518 §6.2.1.2)', () {
    // Throwaway P-256 keys: tiny private scalars, chosen because one public
    // coordinate starts with a zero byte.
    const paddedKeys = {
      'x': {
        'kty': 'EC',
        'crv': 'P-256',
        'x': 'AFVDiUrz0A7X10Cr29dclrBod7eH219w7qeLkKjXwAo',
        'y': 'u0yFo9jqKe-q-iRAaRLdhNWxTcMr9lbvbGvVil2UP5I',
        'd': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAXs',
      },
      'y': {
        'kty': 'EC',
        'crv': 'P-256',
        'x': 'mGriUG8f8QTQQjCGHY9LSY9LxMbQCbMPdUTcEpuC0o0',
        'y': 'ADzMwKZGDgrjKKTZfTx7YdhvxiicGJ8lJREMRBuwfpc',
        'd': 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAACs',
      },
    };

    paddedKeys.forEach((coordinate, privateJwk) {
      final publicJwk = {...privateJwk}..remove('d');
      final signer = SDKeySigner(SdPrivateKey(
          Map<String, dynamic>.of(privateJwk), SdJwtSignAlgorithm.es256));
      final holderKey = SdPublicKey(
          Map<String, dynamic>.of(publicJwk), SdJwtSignAlgorithm.es256);

      test('a full-length $coordinate matches the shortened one', () async {
        final shortened = holderKey.toJson()[coordinate] as String;
        expect(shortened.length, lessThan(publicJwk[coordinate]!.length),
            reason: 'the key must exercise the shortened form');

        final sdJwt = await issue(cnf: {'jwk': publicJwk});
        final presented = await handler.present(
          sdJwt: sdJwt,
          disclosuresToKeep: sdJwt.disclosures,
          presentWithKbJwtInput:
              PresentWithKbJwtInput('aud', signer, holderKey, nonce: 'n'),
        );
        expect(kbPayload(presented)['nonce'], 'n');
      });

      test('a shortened $coordinate still matches', () async {
        final sdJwt = await issue(cnf: {'jwk': holderKey.toJson()});
        final presented = await handler.present(
          sdJwt: sdJwt,
          disclosuresToKeep: sdJwt.disclosures,
          presentWithKbJwtInput:
              PresentWithKbJwtInput('aud', signer, holderKey, nonce: 'n'),
        );
        expect(kbPayload(presented)['nonce'], 'n');
      });
    });

    test('malformed or empty values match nothing', () {
      final jwk = holderPublic.toJson();
      for (final value in ['', '!!!!', 'A', 42, null]) {
        expect(sameJwkKey(jwk, {...jwk, 'x': value}), isFalse,
            reason: 'x = $value');
      }
    });

    test('trailing zero bytes are not ignored', () {
      final jwk = holderPublic.toJson();
      final longer = base64Url.encode([
        ...base64Url.decode(base64Url.normalize(jwk['x'] as String)),
        0,
      ]);
      expect(sameJwkKey(jwk, {...jwk, 'x': longer}), isFalse);
    });
  });

  group('holder key types', () {
    String pem(String name) =>
        File('test/resources/${name}_key.pem').readAsStringSync();

    Future<SdJwt> presentWith(
        SdPrivateKey privateKey, SdPublicKey publicKey) async {
      final sdJwt = await issue(cnf: {'jwk': publicKey.toJson()});
      return handler.present(
        sdJwt: sdJwt,
        disclosuresToKeep: sdJwt.disclosures,
        presentWithKbJwtInput: PresentWithKbJwtInput(
            'aud', SDKeySigner(privateKey), publicKey,
            nonce: 'n'),
      );
    }

    test('an OKP (Ed25519) key is accepted', () async {
      final presented = await presentWith(
          SdPrivateKey(pem('ed25519_sdjwt_test_holder_private'),
              SdJwtSignAlgorithm.eddsa),
          SdPublicKey(pem('ed25519_sdjwt_test_holder_public'),
              SdJwtSignAlgorithm.eddsa));
      expect(kbPayload(presented)['nonce'], 'n');
    });

    test('an RSA key is accepted', () async {
      final presented = await presentWith(
          SdPrivateKey(pem('rsa_sdjwt_test_private'), SdJwtSignAlgorithm.rs256),
          SdPublicKey(pem('rsa_sdjwt_test_public'), SdJwtSignAlgorithm.rs256));
      expect(kbPayload(presented)['nonce'], 'n');
    });

    final refusesHolderKey = throwsA(isA<Exception>().having(
        (error) => error.toString(),
        'message',
        contains('must be a public EC, OKP or RSA key')));

    test('a symmetric (oct) key is refused, even when cnf matches', () {
      const sharedSecret = 'not-a-real-secret-for-tests-only';
      expect(
          presentWith(SdPrivateKey(sharedSecret, SdJwtSignAlgorithm.hs256),
              SdPublicKey(sharedSecret, SdJwtSignAlgorithm.hs256)),
          refusesHolderKey);
    });

    test('a private key passed as the holder public key is refused', () {
      final privatePem = pem('ecdsa_sdjwt_test_holder_private');
      expect(
          presentWith(SdPrivateKey(privatePem, SdJwtSignAlgorithm.es256),
              SdPublicKey(privatePem, SdJwtSignAlgorithm.es256)),
          refusesHolderKey);
    });
  });
}
