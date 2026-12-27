#!/bin/sh
# Run by socat for a connection: answers an HTTP request with the address it came from. The request
# is read first: closing a connection with unread data resets it, and the answer may be lost.
sed '/^.$/q' >/dev/null
echo "$SOCAT_PEERADDR"
