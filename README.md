# ICEcash Insurance API

A JSON API around the ICEcash consumer flow for motor insurance and licence renewal
(Zimbabwe): check a vehicle registration, send and verify a one-time code, get an
itemised renewal quote. It never starts a payment.

Live: **https://icecash-renew.vercel.app**
Docs: **https://icecash-renew.vercel.app/docs**

## Endpoints

| Method | Path | Body | Returns |
|---|---|---|---|
| `GET` | `/api/health` | — | Service status |
| `POST` | `/api/start` | `{vrn}` | `sessionId`, `maskedMobile`, `vehicle` |
| `POST` | `/api/verify-otp` | `{sessionId, otp}` | `vehicleDetails` |
| `POST` | `/api/quote` | `{sessionId, type, duration}` | `quote {items, total, otherCharges}` |
| `POST` | `/api/flow` | `{vrn, otp, type, duration, …}` | Whole flow in one call |
| `GET` | `/api/session/<id>/log` | — (admin) | Outbound ICEcash requests for a session |
| `GET` | `/api/sessions` | — (admin) | Live sessions and request counts |

`type` is 1–5 (1 insurance, 2 insurance + licensing, 3 + ZBC, 4 licensing, 5 licensing + ZBC)
and `duration` is 4–12 months.
The `otp` is 4 alphanumeric characters, all uppercase (e.g. `A1B2`); lowercase input is converted.

### API key

Set `API_KEY` on the deployment to a long random value, for example from
`openssl rand -hex 32`, and send it in the `X-Api-Key` header. Every endpoint except
`/api/health` and the admin ones needs it. Without `API_KEY` on the deployment they answer `503`;
with a wrong or missing key, `401`. Keep it on a server, never in a web page or an app.

### Quick start

```bash
curl -X POST https://icecash-renew.vercel.app/api/start \
  -H "X-Api-Key: $API_KEY" -H "Content-Type: application/json" -d '{"vrn":"AFW5432"}'
# -> { "sessionId": "…", "maskedMobile": "263XXXXXXX03", "stage": "awaiting_otp" }

curl -X POST https://icecash-renew.vercel.app/api/verify-otp \
  -H "X-Api-Key: $API_KEY" -H "Content-Type: application/json" -d '{"sessionId":"<id>","otp":"A1B2"}'

curl -X POST https://icecash-renew.vercel.app/api/quote \
  -H "X-Api-Key: $API_KEY" -H "Content-Type: application/json" -d '{"sessionId":"<id>","type":2,"duration":4}'
```

## How it works

- The flow pauses for an OTP, so `POST /api/start` returns a `sessionId` that ties the
  ICEcash cookie jar and the flow state together across requests. Sessions live in memory
  on the serverless instance and expire after 15 minutes.
- The OTP goes to the mobile number registered on the vehicle and is single use.
- The quote page is parsed into labelled lines (`Insurance Premium`, `Licence Fee`,
  `ZBC Levy`, `Total Due`), with `total` and `otherCharges` derived.

## Project layout

```
api/insurance.py      Flask API (Vercel serverless function)
icecash_renew.py      Shared ICEcash client and HTML parsers (CLI + helpers)
IceCashRenew.java     Java prototype of the same flow
public/index.html     Welcome page
public/docs.html      API documentation
vercel.json           Vercel build + routes
requirements.txt      flask
```

## Run locally

```bash
pip install flask
API_KEY=dev flask --app api.insurance run --port 5000
curl http://localhost:5000/api/health

# tests (they contact nobody)
python -m unittest discover -s tests
```

## Deploy

```bash
vercel --prod
```

## Request log (admin)

Each session records the outbound ICEcash calls (method, path, form, status, response size)
with the OTP redacted: `Verify[OTP]` -> `****`.
Set `ADMIN_TOKEN` on the deployment, then:

```bash
curl https://icecash-renew.vercel.app/api/session/<sessionId>/log -H "X-Admin-Token: $ADMIN_TOKEN"
curl https://icecash-renew.vercel.app/api/sessions -H "X-Admin-Token: $ADMIN_TOKEN"
```

The homepage playground has a **Request log** tab that appears once you unlock it with the token.

## Notes

This drives the consumer site (`https://core-api.icecash.mobi/mobi/insurance`), not a
partner API. Do not log OTPs or session ids.
