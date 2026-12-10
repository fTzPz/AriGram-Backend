# AriCord core

Independent companion component for official Discord OAuth2 integration. Its temporary home is this private branch until the owner creates a dedicated AriCord repository. The source does not modify AriGram's routes or data. It includes a real authorization URL generator with minimum identify scope, hashed persistent browser-bound one-time state and replay/expiration tests. The registered Discord application, exact callback, HTTPS routes, authorization-code exchange, encrypted token storage, bot permissions, Android/Windows UI and distribution are not implemented by this commit. No normal Discord account automation. The client must use the official Discord authorization page and must never ask for user tokens or passwords.

The shared branding palette is in branding.json. Run tests with `python -m unittest discover -s tests -p test_aricord_oauth.py -v`. This is a core component, not a buildable native app.
