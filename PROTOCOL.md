# EtherNet/IP protocol introduction

For readers who do not know EtherNet/IP yet. It explains the words and the
shape of the protocol that the other documents of `go-ethernetip` assume. It
does not replace the CIP specifications.

## What it is

EtherNet/IP connects programmable controllers (PLCs) to remote I/O, drives,
robots and sensors. "IP" stands for Industrial Protocol. It is best known
from Rockwell Automation (Allen-Bradley) systems, and many vendors support
it. ODVA publishes the specifications.

It is two things: **CIP**, the Common Industrial Protocol, which defines
objects and services, and a way to carry CIP over ordinary TCP and UDP. CIP
also runs over other networks, such as DeviceNet.

`go-ethernetip` implements both sides, with the tag services of Logix
controllers; [docs/LIMITATIONS.md](docs/LIMITATIONS.md) lists what it does
not do.

## Roles and data model

The **originator** opens a connection and the **target** accepts it. For I/O
data the words are **scanner** (usually the PLC) and **adapter** (usually the
I/O module).

A CIP device is a set of objects. Each is addressed by **class**, **instance**
and **attribute**: class 1 is Identity, and its instance 1, attribute 1 is the
vendor ID. A request names such a path and a service, for example Get
Attribute Single. Process data are in instances of the **Assembly** object,
which put many values in one block.

Logix controllers add names: a program reads the **tag** `Tank1.Level`.

There are two kinds of messages:

- **Explicit messages** are a request and an answer, over TCP: read a
  parameter, write a tag.
- **Implicit messages**, or I/O, are blocks of process data sent at a fixed
  interval over UDP, without a request. Their meaning was agreed when the
  connection was opened, hence the name.

## On the wire

```text
TCP 44818: explicit messages       UDP 2222: implicit messages (I/O)
  └─ encapsulation header            └─ common packet format
       └─ common packet format            └─ connection ID, sequence, data
            └─ CIP request

UDP 44818: discovery (ListIdentity)
```

| Layer | Role | Package |
|---|---|---|
| Encapsulation | sessions, commands, discovery | `encap` |
| CIP | paths, services, data types | `cip` |
| Explicit messages | originator and target | `client`, `server` |
| I/O | datagrams, and the scanner | `implicit`, `scanner` |
| Vendor side | Logix tags, device description files | `logix`, `eds` |

Numbers are sent with the least significant octet first.

## A typical exchange

```mermaid
sequenceDiagram
    participant S as Scanner
    participant A as Adapter
    S->>A: TCP 44818: RegisterSession
    A-->>S: session handle
    S->>A: Forward_Open (assemblies, sizes, interval)
    A-->>S: connection IDs
    loop every interval, for example 10 ms
        S->>A: UDP 2222: outputs
        A-->>S: UDP 2222: inputs
    end
    S->>A: TCP 44818: Forward_Close
```

- To read one parameter, the exchange stops after the session: a request
  goes out over TCP and the answer comes back.
- If the I/O data of the other side stay away for a few intervals, the
  connection times out. What the outputs then do is up to the device:
  usually a state chosen in its configuration.

## Terms

| Term | Meaning |
|---|---|
| CIP | Common Industrial Protocol: objects and services |
| Path, EPATH | the encoded address of an object, or the route to a device |
| Forward_Open | the request that opens a connection |
| RPI | requested packet interval: how often I/O data are sent |
| O→T, T→O | the direction of I/O data: originator to target, and back |
| Assembly | an object that groups process data into one block |
| UCMM | unconnected messaging: explicit requests without a connection |
| Class 1, Class 3 | the transport of I/O connections, and of explicit ones |
| EDS | electronic data sheet: the vendor's description of a device |
| Backplane | the internal bus of a rack; a path can route through it to a slot |

## Security

Plain EtherNet/IP has none: whoever reaches a device can read it, write it
and open its outputs. ODVA defines **CIP Security**, which puts TLS below the
TCP messages and DTLS below the UDP ones, with certificates or keys. Many
installed devices do not support it, so separation of the network is the usual
protection. [SECURITY.md](SECURITY.md) says what this library offers.

## What to read next

- [README.md](README.md): install and quick starts
- [docs/EXPLICIT.md](docs/EXPLICIT.md) and [docs/IMPLICIT.md](docs/IMPLICIT.md): the two kinds of messages
- [docs/LOGIX.md](docs/LOGIX.md): tags of Logix controllers
- [docs/LIMITATIONS.md](docs/LIMITATIONS.md): what is not implemented
- the CIP specifications, available from [ODVA](https://www.odva.org/), which
  also has free overviews
