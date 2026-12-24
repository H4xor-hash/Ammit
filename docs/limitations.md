# Limitations

The ARTEX rules come from reading its source at commit `16d3a3f`. Another version may behave differently.

## An operator can avoid the strongest rules

User-Agents can be edited. Someone who changes them removes AX-1001 to AX-1004, and what remains usually
supports only `automated-tooling`. The wordlist rules AX-1006 and AX-1007 still work with any
User-Agent, but not if the wordlist is replaced or the requests are spread over many addresses. The behaviour
rules AX-3001 to AX-3004 also ignore the User-Agent, except that AX-3002 needs it to tell tools apart. An
operator who paces requests slowly or changes address between steps avoids them. Loading one image, or sending any
Referer, avoids AX-3003.

The wordlist rules need the paths at the top of the site. They miss `/app/api/v1/enrolment`. AX-2003 knows common SQL injection
probes in the query, not every way to write one.

## A match can be forged

Anyone can send `norma/0.4` as a User-Agent. `artex-confirmed` means the default ARTEX markers were
present, not that a particular person ran it. The Norma agent library is a separate project, so another
program built on it can trigger AX-1001.

Someone with many addresses can also forge many clients. The oldest stored alerts then make room for new ones, and
when 1,000 messages wait for a webhook, further ones are dropped and that is logged.

## What access logs do not show

- Request bodies, so payloads in a POST are invisible.
- Traffic to anything but your web servers, such as port scans. Zeek and Suricata logs add SSH clients.
- Passive reconnaissance, which never touches you.

## Ordinary scanners

The tier 2 rules cover the tools ARTEX bundles, not every scanner. A client that only tries a WordPress login page, for example,
raises no alert.

## Not implemented yet

- Incoming syslog over TLS, and log files on Windows in the IIS format.
- Separate users for the API. One token has all rights.

## Following logs

- Lines are not lost when a log is renamed and the server opens a new one. With `copytruncate`, lines written during the
  switch can be.
- The reading position is saved when the program stops normally. After a crash it goes back to the last saved
  one, so it may report the same alerts again, with the same `id`. If the log was rotated while the program was stopped, the rest of
  the old file is not read. Check it with `ammit replay`.
- Behaviour that a restart cuts in two may be missed, because what a client did before is not saved.
- One processor core checks the lines. Ordinary logs run at hundreds of thousands of lines a second, but a client that
  fills 8 KB requests with SQL words brings that down to about 1,300 a second. Files are caught up with later;
  syslog over UDP loses what does not fit.
- Syslog over UDP can lose messages, and the sender's address can be faked.

## Scanning computers

The scan finds what an ordinary install leaves behind. A fork can rename much of it.
[Host scanning](host-scanning.md#what-it-misses) lists the gaps.

## Sessions

Clients are grouped by IP address. Many people behind one address look like one client, and one client
that changes address looks like many. The 100,000 most recently active clients are kept in memory,
both for alerts and for behaviour. Beyond that the oldest is closed early and reported if it scored high
enough, and what it did before is forgotten.

AX-3003 needs a log with the Referer and User-Agent fields, such as the combined format.
