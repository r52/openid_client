@TestOn('browser')
library;

import 'dart:async';
import 'dart:js_interop';

import 'package:openid_client/openid_client_browser.dart';
import 'package:test/test.dart';
import 'package:web/web.dart' show window;

void main() {
  test('trySilentRefresh ignores messages that are not from its iframe',
      () async {
    final authenticator = Authenticator(Client(
        Issuer(OpenIdProviderMetadata.fromJson({
          'issuer': window.location.origin,
          'authorization_endpoint': '${window.location.origin}/auth',
          'response_types_supported': ['token id_token'],
        })),
        'client-id'));

    final timer = Timer.periodic(const Duration(milliseconds: 50), (_) {
      window.postMessage(
          {
            'access_token': 'injected',
            'token_type': 'bearer',
            'state': authenticator.flow.state
          }.jsify(),
          '*'.toJS);
    });
    addTearDown(timer.cancel);

    await expectLater(
        authenticator.trySilentRefresh(timeout: const Duration(seconds: 1)),
        throwsA(isA<TimeoutException>()));
  });
}
