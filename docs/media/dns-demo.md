# Aegis DNS filtering walkthrough

The 20-second walkthrough narrated by Lenore reproduces terminal output captured from [the tested GitHub revision](https://github.com/nextgridit-team/Aegis-DNS/commit/73fd77283a6bfeeadbbf4cb3661728fa0a39b23a). It uses two synthetic names. `$DNS` and `$PORT` stand for the test endpoint.

| Time | DNS question | Observed answer |
| --- | --- | --- |
| 0–5 s | Query `ok.test` over UDP. | `NOERROR` with an A record of `192.0.2.7` from the synthetic upstream. |
| 5–10 s | Query `blocked.test` over UDP. | The local policy returns `NXDOMAIN`. |
| 10–15 s | Repeat the permitted query over TCP. | `NOERROR` and the same A record. |
| 15–20 s | Repeat the blocked query over TCP. | `NXDOMAIN`. |

[Run the same checks locally](../../README.md#try-the-resolver).

## Spoken narration

- 0.1s — Over UDP, the first name resolves to the test address.
- 5.1s — A local rule blocks the second name.
- 10.1s — Switch to TCP. The allowed name still resolves.
- 15.1s — The same rule blocks the second name on both transports.

[Download the narration subtitles](dns-demo.srt).
