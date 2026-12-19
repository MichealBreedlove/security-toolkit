# A timeout, a DNS failure and a successful answer

**Controlled loopback lab.** Three queries for `orders.example.test` produced five DNS messages. The client and fixture exchanged real UDP datagrams on `127.0.0.1` using temporary ports. The name, address and outcomes were chosen for this exercise. No system resolver, live application or shared network interface was queried or monitored.

[Open the five messages in Wireshark](dns.pcap) · [Read the endpoint log](trace.json) · [View the TShark decode](decoded.tsv)

## What happened?

| Frames | Transaction | Observed evidence | Interpretation |
| --- | --- | --- | --- |
| 1 | 0x5101 | The fixture received a query. The client's 150 ms timer expired after 155.355 ms in this run. | The client heard nothing before its deadline. The fixture deliberately withheld a response. |
| 2 and 3 | 0x5102 | A reply arrived with response code 2 and no answer. | The server replied with SERVFAIL. This does not establish that the name is missing. |
| 4 and 5 | 0x5103 | Response code 0 and one A record for 192.0.2.45. | This lookup succeeded. Accessibility of a service at that address was never tested. |

**Support handoff.** The first two attempts failed in different ways. Keep the transaction IDs and the client's timing record together. If this pattern occurred in a real ticket, check the affected client's resolver selection and compare with an authorized resolver log before changing configuration. A missing reply alone cannot identify packet loss, and one good answer cannot establish service recovery.

## Reproduce the diagnosis

From this directory with Node.js 20 or later, run the bundled check and start a fresh trial.

```sh
node verify.cjs
node loopback.cjs
```

The second command writes a unique `run-…` folder here. Pass the printed folder name to `node verify.cjs` as its only argument to check that trial. The timing will vary. The fixture sends one error response and one success response by design. The script checks the exact bytes at receipt and rejects unexpected peers. All data stays local.

Open `dns.pcap` in Wireshark. Filter on `dns.id == 0x5101` to isolate the unanswered query. Then filter on `dns.flags.response == 1` and compare the two server replies. With TShark available on your path, reproduce [the table](decoded.tsv) offline.

```sh
tshark -n -r dns.pcap -T fields -E header=y -e frame.number -e frame.time_relative -e dns.id -e dns.qry.name -e dns.flags.response -e dns.flags.rcode -e dns.a
```

## Evidence boundary

[The recorder](loopback.cjs) wraps each received DNS payload in a Wireshark Upper PDU record, link type 252. The wrapper selects the DNS decoder. There are no invented transport headers or wire-level timestamps. Timing comes from the application observing each exchange, including scheduling overhead. The timer expiration appears only in the JSON log. No timeout frame was fabricated.

[The verifier](verify.cjs) compares all five payloads and observation times against the log, including IDs, response flags and the final answer. This check validates consistency between the files. The bundled run used Node.js 26.13.0 and TShark 4.6.4 on Windows.
