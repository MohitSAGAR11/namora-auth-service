# Namora Auth Service

The login service of the Namora application. People sign up with an email and a password. After sign-in they get two JSON Web Tokens (JWT): an access token for requests, and a refresh token to get new ones.

Built with Java 21, Spring Boot 4.0.1, Spring Security and PostgreSQL.

## What it does

- Creates accounts with an email and a password. Passwords are stored as bcrypt hashes.
- Signs people in and gives them an access token and a refresh token.
- Exchanges a refresh token for a new pair of tokens.
- Signs people out by deleting their refresh token.
- Asks for the access token on every path outside `/api/auth`. At the moment these are only the generated API pages.

## Endpoints

All endpoints take and return JSON.

| Method | Path | Send | Answer |
|--------|------|------|--------|
| POST | `/api/auth/signup` | `email` (a valid address), `password` (at least 6 characters) | `200` with `{"message": "User registered successfully!"}` |
| POST | `/api/auth/signin` | `email`, `password` | `200` with the tokens |
| POST | `/api/auth/refresh` | `refreshToken` | `200` with new tokens |
| POST | `/api/auth/logout` | the header `Authorization: Bearer <access token>`, no body | `200` with `{"message": "Logout successfully!"}` |

Sign-in and refresh answer with the same fields:

```json
{
  "accessToken": "<token>",
  "refreshToken": "<token>",
  "tokenType": "Bearer",
  "expiresIn": 3600000,
  "email": "user@example.com"
}
```

`expiresIn` is the lifetime of the access token in milliseconds.

**Errors.** Every failed request is answered with `403` and an empty body. This is the same for a wrong password, a missing or invalid field, an email that is already in use, a refresh token that is no longer valid, and a logout without a valid token. The code contains a handler that would answer with `400` or `409` and a message, but it is not switched on yet.

[swagger.yml](swagger.yml) describes the same endpoints in the OpenAPI format. You can open it in the [Swagger Editor](https://editor.swagger.io). The running service also creates API pages at `/swagger-ui/index.html` and `/v3/api-docs`, but they need an access token like every other path outside `/api/auth`.

## How the tokens work

Both tokens are JWTs signed with `JWT_SECRET`. Anyone can read what is inside, but nobody can change it without the secret.

| | Access token | Refresh token |
|---|---|---|
| Used for | the `Authorization: Bearer` header | `/api/auth/refresh` |
| Lifetime | `JWT_ACCESS_TOKEN_EXPIRATION`, 1 hour in the example file | `JWT_REFRESH_TOKEN_EXPIRATION`, 24 hours in the example file |
| Claims | `sub` (the email), `iat` (issued at), `exp` (expires at) | the same |
| Stored | nowhere on the server | with the user in the database |

- The length of the secret decides the algorithm: HS256 from 32 bytes, HS384 from 48 bytes and HS512 from 64 bytes.
- Each user has one refresh token. A refresh or a new sign-in replaces it, and the old one stops working.
- Logout deletes the refresh token. An access token that was already given out keeps working until it expires.

## Set it up

You need Java 21 and a PostgreSQL database. The service creates its `users` table itself, but the database has to exist.

Copy the example file and fill in your own values:

```bash
cp .env.example .env
```

| Name | Value |
|------|-------|
| `SERVER_PORT` | Port of the service, `8087` in the example file |
| `DB_URL` | Address of the database: `jdbc:postgresql://<host>:5432/<database>` |
| `DB_USERNAME` | Database user |
| `DB_PASSWORD` | Database password |
| `JWT_SECRET` | A long random text, at least 32 characters. The placeholder in the example file is shorter, and sign-in fails until you replace it |
| `JWT_ACCESS_TOKEN_EXPIRATION` | Lifetime of the access token in milliseconds, `3600000` in the example file |
| `JWT_REFRESH_TOKEN_EXPIRATION` | Lifetime of the refresh token in milliseconds, `86400000` in the example file |
| `SPRING_APPLICATION_NAME` | Name of the service, `auth-service` in the example file |

There are no default values, so set all of them. The service reads `.env` from the folder you start it in. Normal environment variables with the same names work too. `.env` is ignored by git. Keep it that way, because it holds your passwords.

If PostgreSQL refuses the time zone `Asia/Calcutta`, which some of its Docker images don't know, set `JAVA_TOOL_OPTIONS=-Duser.timezone=Asia/Kolkata` before you start the service.

## Run it

```bash
chmod +x mvnw            # Linux and macOS, only once
./mvnw spring-boot:run   # Windows: .\mvnw.cmd spring-boot:run
```

Then create an account, sign in and use the token:

```bash
curl -X POST http://localhost:8087/api/auth/signup \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"<a test password>"}'

curl -X POST http://localhost:8087/api/auth/signin \
  -H "Content-Type: application/json" \
  -d '{"email":"user@example.com","password":"<a test password>"}'

curl -X POST http://localhost:8087/api/auth/logout \
  -H "Authorization: Bearer <access token>"
```

## Test it

```bash
./mvnw test
```

There is one test. It starts the whole service, so it needs the variables above and a running PostgreSQL. The endpoints have no tests of their own yet.

## Known limits

- Errors don't say what went wrong, see [Endpoints](#endpoints).
- The two tokens look the same inside, so the service also accepts a refresh token as an access token.
- Refresh tokens are stored as plain text.
- There are no roles, no email check, no password reset and no limit on sign-in attempts.
- A web page on another address can't call the service from the browser, because CORS is not set up.

## Project structure

```text
src/main/java/com/namora/auth_service
├── controller   # The four endpoints
├── service      # Sign-up, sign-in, refresh and logout
├── util         # Creates and checks the tokens
├── config       # Security rules, token check for each request, reads .env
├── dto          # Request and answer fields
├── entity       # The users table
├── repository   # Access to the database
└── exception    # Error answers, not switched on yet
```
