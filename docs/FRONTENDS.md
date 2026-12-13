# Adding a proxy frontend

A **frontend** is one nginx serving traffic for your sites. A fresh
installation has one. Adding more is how you survive losing a machine,
serve two regions, or take a proxy out for maintenance without taking
the sites down with it.

This page is the whole process: what happens, what the new machine
needs, and what to do when a step refuses.


## What happens when you add one

```mermaid
sequenceDiagram
    autonumber
    participant You as You, in the panel
    participant Core as Control plane
    participant Host as The new machine

    You->>Core: Name it, and give its agent address
    Core-->>You: An enrolment token, good 15 minutes, once
    You->>Host: Run the one command shown
    Host->>Host: Generate a private key — it never leaves
    Host->>Core: Certificate request + token
    Core->>Core: Check the token: unused, unexpired, this name
    Core-->>Host: Signed certificate + the fleet CA
    Host->>Host: Write ca.crt, tls.crt, tls.key — start nginx
    You->>Core: Test it
    Core->>Host: Who are you?
    Host-->>Core: nginx version, agent version, revision served
    Core-->>You: It answered
    You->>Core: Add it
    Note over Core,Host: In the fleet, serving nothing yet
    You->>Core: Place sites on it, then Apply
    Core->>Host: Configuration for the sites placed here
```

The shape to notice: **the private key is made on the machine that will
use it and is never sent anywhere.** The token proves the request was
invited; it buys one signature, for the name and address you typed, for
fifteen minutes.


## Before you start

| | |
|---|---|
| A machine with Docker | it will run `rpm-proxy` |
| It can reach this control plane | once, to redeem the token |
| You can reach **its** port 9443 | permanently — this is how configuration arrives |
| A name you will recognise | `edge-2`, `frankfurt`, whatever you call it |

**The direction matters.** The control plane connects *to* the
frontend, not the other way round, so a machine behind NAT or behind a
firewall you do not control cannot join a fleet yet. Reversing that is
[ADR-013](adr/0013-shared-waf-profiles-and-dial-out-agents.md),
accepted and not yet built.


## Doing it

**Fleet → Add a frontend.** Four steps.

**1 · Name it.** A name, and the address this control plane will use to
reach its agent — `https://edge-2.example.net:9443`. The root of the
agent, no path.

**2 · Prepare the host.** The panel mints a token and shows one
`docker run` command. Run it on the new machine. The proxy generates
its key, has a certificate signed, writes the three files and starts.
Nothing secret is shown in the panel to be copied by hand.

**3 · Reach it.** The panel asks the agent who it is and shows what
answered: nginx version, agent version, the id it reports for itself,
and the revision it is serving. If it does not answer, nothing has been
stored yet — go back and correct the address.

**4 · Add it.** It joins the fleet enabled, serving nothing.

Then **place sites on it and press Apply.** Until you do, it holds no
configuration and no traffic reaches it.


## When a step refuses

| What you see | What it means |
|---|---|
| *nothing answered at …* | the address is wrong, the proxy is not running, or port 9443 is not reachable from here |
| *the agent address must start with http:// or https://* | an address was typed without a scheme |
| *… is a link-local address* | that range holds the cloud metadata endpoint; an agent is never there |
| *that name is already in use* | names are unique within a fleet |
| *the control plane refused the token* | spent, expired, or from a different wizard. Step back and forward for a new one |

A token is spent the moment it is presented, so a second attempt with
the same command always fails. That is deliberate.


## Removing one

Same list, the delete action on its row. It is **refused while sites
are still placed on it** — move them first, or the sites would quietly
stop being served by anything.

Removing a frontend takes nothing down on the machine itself. It stops
being part of the fleet; the container keeps running until you stop it.


## What the machine ends up holding

```
/etc/rpm/agent/ca.crt     the fleet authority, so it recognises this control plane
/etc/rpm/agent/tls.crt    its own certificate, signed by that authority
/etc/rpm/agent/tls.key    its private key, mode 0600, generated locally
```

Those are what the agent presents and verifies on every connection. The
authority is created by your installation the first time a frontend is
enrolled, and its key is sealed with the rest of your secrets.
