# Feeding data into CAID

Start the ML service, the backend and the dashboard first. Run these commands from the project folder.

## 1. Replay real attack recordings

```powershell
python simulator/replay_recording.py windows2 --fast --as-live
```

| Recording | What happens in it |
|---|---|
| `windows1` | A downloaded program steals passwords from memory |
| `windows2` | A fake image file runs, then ProcDump steals passwords |
| `cloudtrail` | One AWS user deletes permission policies in bursts |

- `--fast` sends only the event types the rules use, as a real log collector would. Without it, all 40,000 to 50,000 logs are sent, which takes several minutes on MySQL.
- `--speed 20` plays the recording 20 times faster than real time, so the incident grows on screen.
- `--as-live` moves the times so the recording ends now. Say so if a judge asks.

Without `--as-live`, sending the same recording twice stores nothing new.

## 2. Collect live events from a Windows PC

Open PowerShell **as administrator**, go to the project folder, then run:

```powershell
powershell -ExecutionPolicy Bypass -File collector\windows_collector.ps1
```

Add `-DryRun` to see what would be sent without sending it. Press Ctrl+C to stop.

### Live demo idea

Use a test PC or virtual machine, and practise first.

1. Mistype the password of a test account 6 times, then sign in correctly.
2. Create another test account and add it to the Administrators group.
3. The incident appears within a few seconds of step 2.
4. Delete the extra account afterwards.

Step 1 alone does **not** raise an incident, because people often forget passwords. That is a good point to explain to judges.

### Privacy

Usernames, computer names and IP addresses from suspicious events can reach Groq in the AI report. Leave the Groq keys empty in `.env` to keep everything on your computer.

## 3. API key

Every backend request must send the key in an `X-API-Key` header. It is stored in two private files that must match:

- `CAID_API_KEY` in `.env`, used by the scripts and the dashboard
- `caid.api-key` in the backend's `application-local.properties`

If the backend has no key, it accepts requests only from its own computer. The built dashboard in `CAID/dist` has no way to add the key, so use `npm run dev` for demos.
