# Case File 1: FieldLink

Ironveil Systems has one pitch, repeated in every sales deck: "we
don't trust vendor crypto, we build our own." For eight years that
was a selling point. Then their largest client, renewing a contract
worth more than the rest of the business combined, made one condition
non-negotiable: an independent audit, the first Ironveil has ever
allowed.

Wren Castellano gets the engagement. The first thing handed over is
FieldLink, the oldest product still in the field -- a "secure"
protocol for short-range unit-to-unit radio links. Wren pulls the
binary off a live unit and starts reading, not attacking. The
protocol's own banner hands over more than it should on connect
alone. The rest -- the actual commands, the actual secrets -- are
sitting behind something that looks like encryption and isn't.

One repeating byte, found the moment anyone bothers to disassemble
the thing properly. Whoever wrote this never expected anyone to look.
