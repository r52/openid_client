@TestOn('vm')
library;

import 'dart:async';
import 'dart:convert';
import 'dart:io';

import 'package:openid_client/openid_client_io.dart';
import 'package:test/test.dart';

void main() {
  group('Authenticator', () {
    late int port;
    late Authenticator authenticator;
    late Future<Credential> result;

    Future<String> send(String path) async {
      final socket = await Socket.connect(InternetAddress.loopbackIPv4, port);
      socket.write('GET $path HTTP/1.1\r\n'
          'Host: localhost:$port\r\nConnection: close\r\n\r\n');
      try {
        return await utf8.decodeStream(socket);
      } finally {
        socket.destroy();
      }
    }

    setUp(() async {
      final free = await ServerSocket.bind(InternetAddress.loopbackIPv4, 0);
      port = free.port;
      await free.close();

      final client = Client(
          Issuer(OpenIdProviderMetadata.fromJson({
            'issuer': 'https://issuer.example',
            'authorization_endpoint': 'https://issuer.example/auth',
            'token_endpoint': 'https://issuer.example/token',
            'response_types_supported': ['code'],
          })),
          'client-id');
      final launched = Completer<void>();
      authenticator = Authenticator(client,
          port: port, urlLancher: (_) => launched.complete());
      result = authenticator.authorize();
      await launched.future;
    });

    test('keeps waiting for the response after a malformed request', () async {
      final expectation = expectLater(
          result,
          throwsA(isA<OpenIdException>()
              .having((e) => e.code, 'code', 'access_denied')));

      expect(await send('/?state=%ff'), startsWith('HTTP/1.1 400'));
      expect(await send('/favicon.ico'), startsWith('HTTP/1.1 200'));
      expect(
          await send('/?error=access_denied&state=${authenticator.flow.state}'),
          allOf(startsWith('HTTP/1.1 200'),
              contains('You can now close this window')));

      await expectation;
    });

    test('is not reachable from other devices', () async {
      final expectation = expectLater(result, throwsException);
      final addresses = [
        for (var i in await NetworkInterface.list(
            type: InternetAddressType.IPv4, includeLoopback: false))
          ...i.addresses
      ];
      if (addresses.isEmpty) markTestSkipped('No network interface');

      for (var address in addresses) {
        await expectLater(
            Socket.connect(address, port, timeout: const Duration(seconds: 2)),
            throwsA(isA<SocketException>()));
      }
      await authenticator.cancel();
      await expectation;
    });
  });
}
