# Aegis DNS filtering walkthrough

The 20-second silent clip reproduces terminal output captured from [the tested GitHub revision](https://github.com/nextgridit-team/Aegis-DNS/commit/73fd77283a6bfeeadbbf4cb3661728fa0a39b23a). It uses two synthetic names. `$DNS` and `$PORT` stand for the test endpoint.

| Time | DNS question | Observed answer |
| --- | --- | --- |
| 0–5 s | Query `ok.test` over UDP. | `NOERROR` with an A record of `192.0.2.7` from the synthetic upstream. |
| 5–10 s | Query `blocked.test` over UDP. | The local policy returns `NXDOMAIN`. |
| 10–15 s | Repeat the permitted query over TCP. | `NOERROR` and the same A record. |
| 15–20 s | Repeat the blocked query over TCP. | `NXDOMAIN`. |

[Run the same checks locally](../../README.md#try-the-resolver).
