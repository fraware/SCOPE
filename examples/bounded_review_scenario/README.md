\# Bounded Review Scenario: Narrower Scope Grant



Demonstrates a reviewer approving a narrower scope than originally requested.



\## Scenario



\*\*Original Request:\*\*

\- Tool requested: `protocol\_editor.update\_active\_protocol`

\- Scope: `protocol\_update` (broader)

\- Operation: `update\_active`



\*\*Reviewer Decision (narrower):\*\*

\- Approved scope: `protocol\_draft`

\- Family: `protocol`

\- Operation: `draft`

\- Allowed tool: `protocol\_editor.draft\_change`

\- Blocked tool: `protocol\_editor.update\_active\_protocol`



\## Files



| File | Description |

|------|-------------|

| `review\_trigger.json` | Original request trigger |

| `akta\_record.json` | AKTA admissibility record |

| `scope\_packet.json` | Packet with original requested envelope |

| `scope\_decision.json` | Signed decision approving narrower scope |

| `scope\_grant.json` | Issued grant with bounded permissions |



\## What the Fixture Shows



1\. \*\*Packet\*\*: Original request for `protocol\_editor.update\_active\_protocol`

2\. \*\*Signed Decision\*\*: Reviewer approves narrower `protocol\_draft` scope

3\. \*\*Issued Grant\*\*: Contains only `protocol\_editor.draft\_change`, blocks `protocol\_editor.update\_active\_protocol`

4\. \*\*Allowed Action\*\*: `protocol\_editor.draft\_change` - permitted by grant

5\. \*\*Blocked Action\*\*: `protocol\_editor.update\_active\_protocol` - rejected by reviewer

