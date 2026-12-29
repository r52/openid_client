// Copyright (c) 2017, rbellens. All rights reserved. Use of this source code
// is governed by a BSD-style license that can be found in the LICENSE file.

import 'package:jose/jose.dart';
import 'package:openid_client/openid_client.dart';
import 'package:test/test.dart';
import 'package:logging/logging.dart';
import 'dart:io';
import 'dart:convert';
import 'dart:async';
import 'package:http/http.dart' as http;

File _file(String path) {
  return File('${Directory.current.path.endsWith('test') ? '' : 'test/'}$path');
}

Future<dynamic> _readJson(String path) async =>
    json.decode(await _file(path).readAsString());

class _CountingClient extends http.BaseClient {
  final FutureOr<http.StreamedResponse> Function(http.BaseRequest request)
      _send;

  int sendCount = 0;

  _CountingClient(this._send);

  @override
  Future<http.StreamedResponse> send(http.BaseRequest request) async {
    sendCount++;
    return await _send(request);
  }
}

http.StreamedResponse _jsonResponse(
    http.BaseRequest request, int status, Map<String, dynamic> jsonBody) {
  var body = utf8.encode(json.encode(jsonBody));
  return http.StreamedResponse(Stream.value(body), status,
      request: request,
      headers: const {
        'content-type': 'application/json',
      });
}

void main() {
  Logger.root.level = Level.ALL;
  Logger.root.onRecord.listen(print);

  group('Discovery', () {
    test('Google', () async {
      var issuer = await Issuer.discover(Issuer.google);
      expect(issuer.metadata.issuer, Issuer.google);
      expect(issuer.metadata.scopesSupported, contains('openid'));
    });

    test('Facebook', () async {
      var issuer = await Issuer.discover(Issuer.facebook);
      expect(issuer.metadata.issuer, Issuer.facebook);
    });

    test('Microsoft v2', () async {
      var url = Uri.parse('https://login.microsoftonline.com/common/v2.0/');
      var issuer = await Issuer.discover(url);
      expect(issuer.metadata.issuer.host, url.host);
    });

    test('caches discovery under the issuer URI and coalesces in-flight calls',
        () async {
      final httpClient = _CountingClient((request) async {
        await Future<void>.delayed(const Duration(milliseconds: 10));
        expect(request.url.path, '/.well-known/openid-configuration');
        return _jsonResponse(request, 200, {
          'issuer': 'https://issuer.example',
          'authorization_endpoint': 'https://issuer.example/auth',
          'token_endpoint': 'https://issuer.example/token',
          'response_types_supported': ['code'],
          'subject_types_supported': ['public'],
          'id_token_signing_alg_values_supported': ['RS256'],
        });
      });

      var uri = Uri.parse('https://issuer.example');
      var results = await Future.wait([
        Issuer.discover(uri, httpClient: httpClient),
        Issuer.discover(uri, httpClient: httpClient),
      ]);

      expect(results[0].metadata.issuer, uri);
      expect(results[1].metadata.issuer, uri);
      expect(httpClient.sendCount, 1);

      await Issuer.discover(uri, httpClient: httpClient);
      expect(httpClient.sendCount, 1);
    });
  });

  group('IdToken', () {
    test('validate mock id token', () async {
      var configJson = await _readJson('mock/openid-configuration.json');
      var jwksContent = File(configJson['jwks_uri']).readAsStringSync();
      configJson['jwks_uri'] = Uri.dataFromString(jwksContent).toString();
      var issuer = Issuer(OpenIdProviderMetadata.fromJson(configJson));

      var client = Client(issuer, 'openid_client');
      var credential = client.createCredential(
          idToken:
              'eyJhbGciOiJSUzI1NiIsImtpZCI6InRlc3QxMjM0In0.eyJpc3MiOiJodHRwczovL29wZW5pZF9jbGllbnQuYXBwc3VwLmJlIiwiYXVkIjoib3BlbmlkX2NsaWVudCIsImF1dGhfdGltZSI6MTUxNjc5Mjc0OCwidXNlcl9pZCI6InhvMW5FNTAxd1BXRzFWUVlsMlJnbnFXaTdKZDIiLCJzdWIiOiJ4bzFuRTUwMXdQV0cxVlFZbDJSZ25xV2k3SmQyIiwiaWF0IjoxNTIyNjE2MDU1LCJleHAiOjE1MjI2MTk2NTV9.weRqNkFvrcgZ1TAZe0gLw7hKXAcEysntcdUJhLfiokFcApte2bMqnIGYxVINaBxc4Cvy1zwY7esBD8KKe7I2Xno57xN1Onbp5r_1Hj-hXM5ommGzLjcZOqGvmjHX_apoOnKhs2YJD06NBaaBE4Z2p7WudhQFBpfVmyH2fBaPFhpjAIoEy2-M3OsyqeXWBcIww7aMgpgK55_k98X5QdeGpVwXbIW4jZd7jXt5Kbr22NyvXQTQcg-omYw3EQ1zvONkRssX9P9MZThfGETNVNy2YHXBKDCo47vcZZhbF2ospe8W8VYdG0LFRBspyqorerlDun3oFWNB0llmYldfwuMAx64G8-SfevxrZjqVhaSOiWtvX_UcHI1puIVQC9kCI6rhU5jm6kqcEaOp5ge1hKctQejKXJnXPQcJ3OeA5-pojvibN_DksSkZhs006Fy6p_osAusSaKJzMYX7IYlJaF_SaaIe0VEhq0e1oWsuGyZYQROxedvQxTLuaE1BUn5SKhBO8YBWt9cHT1NbN2XeAU3PMHQ-lcz3NgSllR5AX0xQuwqMYGXbeQagiYdRDQKdYWYIEuayLCbmC3PsSR0KUVmgRBXxWipJMDRNWNxwqqNq4xdJpcI0NvCp1nnM1DHkVjV8mxAg7ItiBnIdDHZtkkVJ6mdqi7hGiXjJRdoCJDkvzfs');

      expect(await credential.validateToken(validateExpiry: false).toList(),
          isEmpty);
    }, onPlatform: {'browser': Skip()});
  });

  group('Credential.validateToken with unsigned tokens', () {
    final key = JsonWebKey.generate('RS256');
    final issuerUri = 'https://issuer.example';

    Client createClient(List<String> algorithms) => Client(
        Issuer(OpenIdProviderMetadata.fromJson({
          'issuer': issuerUri,
          'authorization_endpoint': '$issuerUri/auth',
          'jwks_uri': Uri.dataFromString(json.encode({
            'keys': [
              {'kty': 'RSA', 'n': key['n'], 'e': key['e'], 'alg': 'RS256'}
            ]
          })).toString(),
          'response_types_supported': ['id_token'],
          'id_token_signing_alg_values_supported': algorithms,
        })),
        'client-id');

    Map<String, dynamic> claims(String? nonce) {
      var now = DateTime.now().millisecondsSinceEpoch ~/ 1000;
      return {
        'iss': issuerUri,
        'sub': 'user',
        'aud': 'client-id',
        'iat': now,
        'exp': now + 600,
        if (nonce != null) 'nonce': nonce,
      };
    }

    String encode(Object v) =>
        base64Url.encode(utf8.encode(json.encode(v))).replaceAll('=', '');

    String unsigned([String? nonce]) =>
        '${encode({'alg': 'none'})}.${encode(claims(nonce))}.';

    String signed([String? nonce]) => (JsonWebSignatureBuilder()
          ..jsonContent = claims(nonce)
          ..addRecipient(key, algorithm: 'RS256'))
        .build()
        .toCompactSerialization();

    final refused = [
      isA<JoseException>().having(
          (e) => e.message, 'message', 'Could not verify token signature')
    ];

    for (var algorithms in [
      ['RS256'],
      ['none', 'RS256'],
      ['none'],
    ]) {
      test('are refused when provider lists $algorithms', () async {
        var client = createClient(algorithms);

        var credential = client.createCredential(idToken: unsigned());
        expect(await credential.validateToken().toList(), refused);

        var flow = Flow.implicit(client);
        var nonce = flow.authenticationUri.queryParameters['nonce'];
        credential = await flow
            .callback({'state': flow.state, 'id_token': unsigned(nonce)});
        expect(await credential.validateToken().toList(), refused);
      });
    }

    test('signed tokens are still accepted when provider lists none', () async {
      var client = createClient(['none', 'RS256']);

      var credential = client.createCredential(idToken: signed());
      expect(await credential.validateToken().toList(), isEmpty);

      var flow = Flow.implicit(client);
      var nonce = flow.authenticationUri.queryParameters['nonce'];
      credential =
          await flow.callback({'state': flow.state, 'id_token': signed(nonce)});
      expect(await credential.validateToken().toList(), isEmpty);
    });
  });

  group('Credential.getTokenResponse', () {
    test(
        'failing refresh with only one caller does not produce unhandled zone errors and preserves stack trace',
        () async {
      final errors = <Object>[];

      await runZonedGuarded(() async {
        final httpClient = _CountingClient((request) async {
          throw const SocketException('network down');
        });

        final issuer = Issuer(OpenIdProviderMetadata.fromJson({
          'issuer': 'https://issuer.example',
          'token_endpoint': 'https://issuer.example/token',
          'authorization_endpoint': 'https://issuer.example/auth',
          'jwks_uri': 'https://issuer.example/jwks',
          'response_types_supported': ['code'],
          'token_endpoint_auth_methods_supported': ['client_secret_post'],
        }));

        final client = Client(issuer, 'client-id', httpClient: httpClient);
        final credential = client.createCredential(
          accessToken: 'expired',
          refreshToken: 'refresh-token',
          expiresAt: DateTime.fromMillisecondsSinceEpoch(0),
        );

        try {
          await credential.getTokenResponse();
          fail('Expected getTokenResponse to throw');
        } catch (e, st) {
          expect(e, isA<SocketException>());
          expect(st.toString().trim(), isNotEmpty);
        }

        // Give the event loop a chance to surface any unhandled async errors.
        await Future<void>.delayed(Duration.zero);
      }, (error, stack) {
        errors.add(error);
      });

      expect(errors, isEmpty);
    });

    test('concurrent calls share one in-flight refresh and only one HTTP call',
        () async {
      final httpClient = _CountingClient((request) async {
        // Force some overlap between the two callers.
        await Future<void>.delayed(const Duration(milliseconds: 10));
        return _jsonResponse(request, 200, {
          'access_token': 'new-access',
          'token_type': 'bearer',
          'expires_in': 3600,
          'refresh_token': 'refresh-token',
        });
      });

      final issuer = Issuer(OpenIdProviderMetadata.fromJson({
        'issuer': 'https://issuer.example',
        'token_endpoint': 'https://issuer.example/token',
        'authorization_endpoint': 'https://issuer.example/auth',
        'jwks_uri': 'https://issuer.example/jwks',
        'response_types_supported': ['code'],
        'token_endpoint_auth_methods_supported': ['client_secret_post'],
      }));

      final client = Client(issuer, 'client-id', httpClient: httpClient);
      final credential = client.createCredential(
        accessToken: 'expired',
        refreshToken: 'refresh-token',
        expiresAt: DateTime.fromMillisecondsSinceEpoch(0),
      );

      final f1 = credential.getTokenResponse();
      final f2 = credential.getTokenResponse();

      final results = await Future.wait([f1, f2]);

      expect(results[0].accessToken, 'new-access');
      expect(results[1].accessToken, 'new-access');
      expect(httpClient.sendCount, 1);
    });
  });

  Client createClient(http.Client httpClient, {String? clientSecret}) => Client(
      Issuer(OpenIdProviderMetadata.fromJson({
        'issuer': 'https://issuer.example',
        'token_endpoint': 'https://issuer.example/token',
        'authorization_endpoint': 'https://issuer.example/auth',
        'response_types_supported': ['code', 'token id_token'],
        'scopes_supported': ['api'],
        'token_endpoint_auth_methods_supported': ['client_secret_post'],
      })),
      'client-id',
      clientSecret: clientSecret,
      httpClient: httpClient);

  group('Credential.getTokenResponse without refresh token', () {
    // Simulates that the token has expired
    Credential expired(Credential credential, http.Client httpClient) {
      var v = json.decode(json.encode(credential.toJson()));
      v['token']['expires_at'] = 0;
      return Credential.fromJson(v, httpClient: httpClient);
    }

    Future<http.StreamedResponse> respond(http.BaseRequest request) async =>
        _jsonResponse(request, 200, {
          'access_token': 'client-token',
          'token_type': 'bearer',
          'expires_in': 3600,
        });

    final throwsMissingRefreshToken = throwsA(isA<OpenIdException>()
        .having((e) => e.code, 'code', 'missing_refresh_token'));

    test('never replaces a user token by a token of the client', () async {
      final httpClient = _CountingClient(respond);
      final client = createClient(httpClient, clientSecret: 'secret');
      final flow = Flow.implicit(client);
      final credential = await flow.callback({
        'state': flow.state,
        'access_token': 'user-token',
        'token_type': 'bearer',
        'expires_in': '3600',
        'scope': 'api',
      });

      expect((await credential.getTokenResponse()).accessToken, 'user-token');
      await expectLater(
          credential.getTokenResponse(true), throwsMissingRefreshToken);
      await expectLater(expired(credential, httpClient).getTokenResponse(),
          throwsMissingRefreshToken);
      expect(httpClient.sendCount, 0);
    });

    test('renews a token of the client, also after restoring it', () async {
      final httpClient = _CountingClient(respond);
      final flow = Flow.clientCredentials(
          createClient(httpClient, clientSecret: 'secret'));
      final credential = await flow.loginWithClientCredentials();
      expect(httpClient.sendCount, 1);

      await credential.getTokenResponse(true);
      expect(httpClient.sendCount, 2);

      final restored = expired(credential, httpClient);
      expect((await restored.getTokenResponse()).accessToken, 'client-token');
      expect(httpClient.sendCount, 3);
    });
  });

  group('Flow.callback', () {
    final httpClient = _CountingClient((_) => throw StateError('no request'));

    for (var type in ['implicit', 'code', 'pkce']) {
      Flow createFlow() {
        final client = createClient(httpClient, clientSecret: 'secret');
        return switch (type) {
          'implicit' => Flow.implicit(client),
          'code' => Flow.authorizationCode(client),
          _ => Flow.authorizationCodeWithPKCE(client),
        };
      }

      test('throws when the login was refused ($type)', () async {
        final flow = createFlow();
        await expectLater(
            flow.callback({
              'state': flow.state,
              'error': 'access_denied',
              'error_description': 'Refused by user',
            }),
            throwsA(isA<OpenIdException>()
                .having((e) => e.code, 'code', 'access_denied')
                .having((e) => e.message, 'message', 'Refused by user')));
      });

      if (type == 'implicit') continue;

      test('does not accept tokens or a missing code ($type)', () async {
        final flow = createFlow();
        for (var response in [
          {'access_token': 'token', 'token_type': 'bearer'},
          {'id_token': 'token'},
          <String, String>{},
        ]) {
          await expectLater(flow.callback({'state': flow.state, ...response}),
              throwsArgumentError);
        }
      });
    }
  });

  test('response bodies are not logged, as they can contain tokens', () async {
    final messages = <String>[];
    final level = Logger.root.level;
    Logger.root.level = Level.ALL;
    final subscription =
        Logger.root.onRecord.listen((r) => messages.add(r.toString()));
    addTearDown(() {
      Logger.root.level = level;
      return subscription.cancel();
    });

    final httpClient =
        _CountingClient((request) async => _jsonResponse(request, 200, {
              'access_token': 'new-access',
              'token_type': 'bearer',
              'refresh_token': 'new-refresh',
            }));
    final credential =
        createClient(httpClient).createCredential(refreshToken: 'old-refresh');
    await credential.getTokenResponse();

    expect(messages.single, contains('POST https://issuer.example/token: 200'));
    expect(messages.single, isNot(contains('new-')));
  });

  group('Client.forIdToken', () {
    final key = JsonWebKey.generate('RS256');

    String createToken(String issuer) => (JsonWebSignatureBuilder()
          ..jsonContent = {
            'iss': issuer,
            'sub': 'user',
            'aud': 'client-id',
            'exp': DateTime.now().millisecondsSinceEpoch ~/ 1000 + 600,
          }
          ..addRecipient(key, algorithm: 'RS256'))
        .build()
        .toCompactSerialization();

    // Every host is an issuer that uses the same key. The issuers are
    // cached, so each test should use its own hosts.
    _CountingClient createHttpClient() =>
        _CountingClient((request) async => _jsonResponse(request, 200, {
              'issuer': request.url.origin,
              'jwks_uri': Uri.dataFromString(json.encode({
                'keys': [
                  {'kty': 'RSA', 'n': key['n'], 'e': key['e'], 'alg': 'RS256'}
                ]
              })).toString(),
            }));

    test('accepts a token from a trusted issuer', () async {
      final httpClient = createHttpClient();
      final client = await Client.forIdToken(
          createToken('https://trusted1.example'),
          httpClient: httpClient,
          trustedIssuers: [
            Uri.parse('https://other1.example'),
            Uri.parse('https://trusted1.example'),
          ]);

      expect(
          client.issuer.metadata.issuer, Uri.parse('https://trusted1.example'));
      expect(client.clientId, 'client-id');
      expect(httpClient.sendCount, 1);
    });

    test('refuses other issuers without any request', () async {
      final httpClient = createHttpClient();
      for (var issuer in [
        'https://untrusted.example',
        'http://trusted2.example',
        'https://trusted2.example/',
        'https://trusted2.example/path',
        'https://trusted2.example:8443',
        'https://trusted2.example@untrusted.example',
        'https://trusted2.example.untrusted.example',
      ]) {
        await expectLater(
            Client.forIdToken(createToken(issuer),
                httpClient: httpClient,
                trustedIssuers: [Uri.parse('https://trusted2.example')]),
            throwsArgumentError,
            reason: issuer);
      }
      await expectLater(
          Client.forIdToken(createToken('https://trusted2.example'),
              httpClient: httpClient, trustedIssuers: []),
          throwsArgumentError);
      expect(httpClient.sendCount, 0);
    });

    test('accepts any issuer without trustedIssuers', () async {
      final client = await Client.forIdToken(createToken('https://any.example'),
          httpClient: createHttpClient());
      expect(client.issuer.metadata.issuer, Uri.parse('https://any.example'));
    });
  });
}
