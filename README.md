# MailMind AI — authentication + Gmail connection starter

This is a runnable JavaScript starter for the requested MailMind AI flow:
- Email/password signup and login (bcrypt)
- Google sign-in with OAuth 2.0
- Persistent server-side sessions
- Separate, explicit Gmail connection flow using Gmail read-only scope
- Multiple Gmail accounts per MailMind user
- User ownership checks on Gmail account and message endpoints
- Basic inbox preview using Gmail message metadata

## 1. Requirements
- Node.js 18+
- A Google Cloud project with Gmail API enabled
- OAuth 2.0 Web application credentials

## 2. Install
```bash
npm install
cp .env.example .env
```
Generate secrets:
```bash
node -e "console.log(require('crypto').randomBytes(48).toString('hex'))"
node -e "console.log(require('crypto').randomBytes(32).toString('hex'))"
```
Put the first value in `SESSION_SECRET` and the second in `TOKEN_ENCRYPTION_KEY`.

## 3. Google Cloud setup
In Google Cloud Console:
1. Create/select a project and enable **Gmail API**.
2. Configure the OAuth consent screen. While in testing, add your own Google account under test users.
3. Create OAuth client credentials of type **Web application**.
4. Add these exact authorized redirect URIs:
   - `http://localhost:3000/auth/google/callback`
   - `http://localhost:3000/gmail/callback`
5. Copy the client ID and secret into `.env`.

For production, use HTTPS callback URLs and configure the OAuth consent screen and verification requirements applicable to your app. Do not request Gmail scope during login.

## 4. Run
```bash
npm run dev
```
Open http://localhost:3000/login.html

## 5. Important implementation notes
- `GET /auth/google` requests only `profile` and `email` for MailMind sign-in.
- `GET /gmail/connect` is protected by the MailMind session and is the only route that requests `gmail.readonly`.
- Gmail OAuth state is random and checked against the session.
- Gmail tokens are encrypted with AES-256-GCM before storage.
- Gmail account queries always include both the Gmail account ID and the logged-in user's ID.
- The inbox endpoint fetches message metadata and snippets, not full message bodies.

## 6. Before a real hackathon demo / production
This is a starter, not a security audit or a finished AI email product. Complete these items:
- Implement real password-reset email delivery with expiring, single-use reset tokens. The current endpoint intentionally returns a generic safe response and does not send email.
- Add CSRF protection to state-changing cookie-authenticated routes; keep SameSite cookies and add Origin checks.
- Use HTTPS, `COOKIE_SECURE=true`, a strong secret manager, backups, monitoring and a production-grade session/database setup.
- Configure Google OAuth consent screen, test users, scopes and verification as required.
- Add account disconnect/revocation and handle expired/revoked refresh tokens.
- Add pagination, retry/backoff and Gmail API quota handling.
- Build the categorization, priority scoring, AI draft generation and human-approved sending workflow. This starter does not send email.
- Add tests for auth, authorization, OAuth state, duplicate registration and cross-user access.
- Add a proper UI error state and accessibility review.

## 7. Existing project integration
This is a standalone starter because no existing source-code project was attached. To merge it safely into your current project, share your project ZIP or repository structure and I can adapt the routes, styles and pages without replacing your existing MailMind functionality.
