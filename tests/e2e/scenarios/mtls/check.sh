# An HTTPS proxy inbound that asks for client certificates (`client_auth`): one of a CA it trusts
# gets through, none and one of another CA do not. The file of the CAs is then replaced while the
# proxy runs. A ticket does not carry a client over that: one whose CA is gone is refused though it
# offers its ticket, one whose CA stayed resumes.

docker compose -p "$project" cp "scenarios/$SCENARIO/." client:/tmp/mtls >/dev/null 2>&1
tls="client sh /tmp/mtls/client.sh"

for version in 1_3 1_2; do
	expect "TLS $version: no certificate is refused" "plain full refused" $tls $version -
	expect "TLS $version: a certificate of another CA is refused" "plain full refused" $tls $version stranger
	expect "TLS $version: a certificate of a CA to come is refused" "plain full refused" $tls $version new
	for who in kept retired; do
		expect "TLS $version: $who gets through" "plain full ok" $tls $version $who $who
		expect "TLS $version: $who resumes" "ticket resumed ok" $tls $version $who $who
	done
done

mark=$(log_mark proxy)
on proxy cp /scenario/client-cas-after.pem /run/proxy/client-cas.pem
expect_log --since "$mark" "the new CAs are read" proxy "reloaded "

for version in 1_3 1_2; do
	expect "TLS $version: a client of the new CA gets through" "plain full ok" $tls $version new
	expect "TLS $version: a ticket does not outlive the client's CA" "ticket full refused" $tls $version retired retired
	expect "TLS $version: a client whose CA stayed resumes" "ticket resumed ok" $tls $version kept kept
done
