@TestOn('vm')
library;

import 'dart:async';
import 'dart:io';

import 'package:openid_client/openid_client_io.dart';
import 'package:test/test.dart';

void main() {
  Authenticator authenticator(int port, Function(String url) urlLauncher) =>
      Authenticator(
        Client(
          Issuer(OpenIdProviderMetadata.fromJson({
            'issuer': 'https://identity.test',
            'authorization_endpoint': 'https://identity.test/authorize',
            'token_endpoint': 'https://identity.test/token',
            'jwks_uri': 'https://identity.test/jwks',
            'response_types_supported': ['code'],
            'subject_types_supported': ['public'],
            'id_token_signing_alg_values_supported': ['RS256'],
          })),
          'client',
        ),
        port: port,
        urlLancher: urlLauncher,
      );

  Future<ServerSocket> hold(int port) =>
      ServerSocket.bind(InternetAddress.anyIPv4, port);

  /// Runs a login up to and including the redirect. What the token exchange
  /// makes of the empty result doesn't matter here.
  Future<void> logInUntilRedirected(int port) async {
    final opened = Completer<String>();
    final ended = authenticator(port, opened.complete)
        .authorize()
        .then<void>((_) {}, onError: (_) {});
    final state = Uri.parse(await opened.future).queryParameters['state']!;
    await Authenticator.processResult({'state': state});
    await ended;
  }

  test('a busy port fails each login once, and a freed port works again',
      () async {
    final holder = await hold(0);
    final port = holder.port;

    // A second, uncaught copy of the error fails this test.
    for (var attempt = 0; attempt < 2; attempt++) {
      await expectLater(
          authenticator(port, (_) => fail('opened the browser')).authorize(),
          throwsA(isA<SocketException>()));
    }
    await holder.close();
    await logInUntilRedirected(port);

    // Throws when the listener is still open.
    await (await hold(port)).close();
  });

  test('a cancelled login leaves no listener open, nor does the login after it',
      () async {
    final holder = await hold(0);
    final port = holder.port;
    await holder.close();

    final opened = Completer<String>();
    final cancelled = authenticator(port, opened.complete);
    final failed =
        expectLater(cancelled.authorize(), throwsA(isA<Exception>()));
    await opened.future;
    await cancelled.cancel();
    await failed;
    await (await hold(port)).close();

    await logInUntilRedirected(port);
    await (await hold(port)).close();
  });
}
