#!/bin/sh
# Installs juist from its package repository: adds the repository and its key
# to apt (Debian, Ubuntu), dnf (Fedora) or pkg (FreeBSD), installs juist, and
# on FreeBSD starts it; on SteamOS it installs the .deb as a system
# extension; on macOS it installs the latest release, checked against its
# twice-signed SHA256SUMS, and starts it. As root, or with sudo or doas at hand:
#   curl -fsSL https://juist.nning.io/install | sh
# JUIST_REPO names another repository than juist's, JUIST_RELEASE another
# release's downloads.
set -eu
repo=${JUIST_REPO:-https://pkg.juist.nning.io/juist}
name=${repo##*/}

die() {
	echo "juist: $*" >&2
	exit 1
}

if [ "$(id -u)" -eq 0 ]; then
	root=
elif command -v sudo >/dev/null 2>&1; then
	root=sudo
elif command -v doas >/dev/null 2>&1; then
	root=doas
else
	die "run it as root"
fi

# get URL FILE: URL into FILE, as root.
get() {
	if command -v curl >/dev/null 2>&1; then
		$root curl -fsSL -o "$2" "$1"
	elif command -v fetch >/dev/null 2>&1; then
		$root fetch -q -o "$2" "$1"
	elif command -v wget >/dev/null 2>&1; then
		$root wget -q -O "$2" "$1"
	else
		die "no curl, fetch or wget to download with"
	fi
}

# put FILE: stdin into FILE, as root.
put() {
	$root tee "$1" >/dev/null
}

# steamos installs the newest .deb from the repository as a system extension,
# checked against the repository's signed index, by its own sysext.sh.
steamos() {
	for c in bsdtar gpgv sha256sum; do
		command -v $c >/dev/null 2>&1 || die "no $c here, which installing on SteamOS needs"
	done
	case $(uname -m) in
	x86_64) arch=amd64 ;;
	aarch64) arch=arm64 ;;
	*) die "$(uname -m) has no juist package" ;;
	esac
	tmp=$(mktemp -d)
	trap '$root rm -rf "$tmp"' EXIT
	for f in key.gpg deb/Release deb/Release.gpg deb/Packages; do
		get "$repo/$f" "$tmp/${f#deb/}"
	done
	gpgv --keyring "$tmp/key.gpg" "$tmp/Release.gpg" "$tmp/Release" >/dev/null 2>"$tmp/gpgv" || {
		cat "$tmp/gpgv" >&2
		die "$repo/deb/Release is not signed by $repo/key.gpg"
	}
	sum=$(awk '$3 == "Packages" && length($1) == 64 { print $1 }' "$tmp/Release")
	echo "$sum  $tmp/Packages" | sha256sum -c --quiet - || die "$repo/deb/Packages is not the one Release names"
	set -- $(awk -v arch="$arch" 'BEGIN { RS = ""; FS = "\n" }
		{
			p = a = v = f = s = ""
			for (i = 1; i <= NF; i++) {
				if ($i ~ /^Package: /) p = substr($i, 10)
				if ($i ~ /^Architecture: /) a = substr($i, 15)
				if ($i ~ /^Version: /) v = substr($i, 10)
				if ($i ~ /^Filename: /) f = substr($i, 11)
				if ($i ~ /^SHA256: /) s = substr($i, 9)
			}
			if (p == "juist" && a == arch) print v, f, s
		}' "$tmp/Packages" | sort -V | tail -n 1)
	[ $# -eq 3 ] || die "$repo has no juist for $arch"
	get "$repo/deb/${2#./}" "$tmp/juist.deb"
	echo "$3  $tmp/juist.deb" | sha256sum -c --quiet - || die "$repo/deb/${2#./} is not the one Packages names"
	mkdir "$tmp/root"
	bsdtar -xOf "$tmp/juist.deb" 'data.tar.*' | bsdtar -xf - -C "$tmp/root" ./usr
	[ -f "$tmp/root/usr/lib/juist/sysext.sh" ] || die "juist $1 cannot be installed on SteamOS; a later release can"
	$root sh "$tmp/root/usr/lib/juist/sysext.sh" install "$tmp/root" </dev/null
}

# signers is packaging/release-signers, whose key signs a release's SHA256SUMS;
# slhdsa_key is packaging/release-slhdsa.pem, whose key signs it too.
slhdsa_key='-----BEGIN PUBLIC KEY-----
MFAwCwYJYIZIAWUDBAMYA0EAb75ZUrTSdWGsT6iJbhzONQNUBIAFhLMyse01AptU
wCR1cCCQ37CRWa8MewYNDYeZ9VX9BD9uI4YDfSf2+OBnvQ==
-----END PUBLIC KEY-----'
signers='juist namespaces="juist-release" ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIK6KY/c5advA2xMo/mQW11QFYAmiUDXPKTqvVruOoe7m'

# slhdsa_verify writes packaging/slhdsa-verify, which checks slhdsa_key's
# signature where no OpenSSL 3.5 is.
slhdsa_verify() {
	cat <<'SLHDSA_VERIFY'
#!/usr/bin/env perl
# slhdsa-verify KEY.pem SIG FILE: exits 0 where SIG is an SLH-DSA-SHA2-256s
# signature of FILE by KEY (FIPS 205, pure, empty context), else 1. Needs
# only Digest::SHA and MIME::Base64, which every Perl since 5.10 carries.
use strict;
use warnings;
use Digest::SHA qw(sha256 sha512);
use MIME::Base64 qw(decode_base64 encode_base64);

my ($N, $H, $D, $HP, $A, $K, $LEN, $M) = (32, 64, 8, 8, 14, 22, 67, 47);
my $SIGLEN = $N * (1 + $K * (1 + $A) + $H + $D * $LEN);
my $SPKI = pack('H*', '3050300b0609608648016503040318034100');

my ($pad256, $pad512);

sub adrsc { substr($_[0], 3, 1) . substr($_[0], 8, 8) . substr($_[0], 19, 1) . substr($_[0], 20, 12) }
sub F { substr(sha256($pad256 . adrsc($_[0]) . $_[1]), 0, $N) }
sub T { substr(sha512($pad512 . adrsc($_[0]) . $_[1]), 0, $N) }

sub set { substr(${ $_[0] }, $_[1], 4) = pack('N', $_[2]) }

# set_type sets the type and clears the words after it, keeping the key pair
# where $_[2] is true.
sub set_type {
	my ($adrs, $type, $keep) = @_;
	my $kp = substr($$adrs, 20, 4);
	substr($$adrs, 16, 16) = pack('N', $type) . ($keep ? $kp : "\0" x 4) . "\0" x 8;
}

# base_2b splits $x into $n integers of $b bits, most significant first.
sub base_2b {
	my ($x, $b, $n) = @_;
	my ($in, $bits, $total, @out) = (0, 0, 0);
	for (1 .. $n) {
		while ($bits < $b) {
			$total = ($total << 8) | ord(substr($x, $in++, 1));
			$bits += 8;
		}
		$bits -= $b;
		push @out, ($total >> $bits) & ((1 << $b) - 1);
		$total &= (1 << $bits) - 1;
	}
	return @out;
}

sub wots_pk {
	my ($sig, $m, $adrs) = @_;
	my @msg = base_2b($m, 4, 2 * $N);
	my $csum = 0;
	$csum += 15 - $_ for @msg;
	push @msg, base_2b(pack('n', $csum << 4), 4, 3);
	my $tmp = '';
	for my $i (0 .. $LEN - 1) {
		set(\$adrs, 24, $i);
		my $x = substr($sig, $i * $N, $N);
		for my $j ($msg[$i] .. 14) {
			set(\$adrs, 28, $j);
			$x = F($adrs, $x);
		}
		$tmp .= $x;
	}
	set_type(\$adrs, 1, 1);
	return T($adrs, $tmp);
}

# up climbs from $node at leaf $idx to the root, by $n authentication
# nodes from $auth, the height in word 2 of ADRS and the index in word 3.
sub up {
	my ($node, $idx, $auth, $n, $adrs) = @_;
	for my $j (0 .. $n - 1) {
		my $sib = substr($auth, $j * $N, $N);
		set(\$adrs, 24, $j + 1);
		set(\$adrs, 28, $idx >> 1);
		$node = ($idx & 1) ? T($adrs, $sib . $node) : T($adrs, $node . $sib);
		$idx >>= 1;
	}
	return $node;
}

sub xmss_pk {
	my ($leaf, $sig, $m, $adrs) = @_;
	set_type(\$adrs, 0);
	set(\$adrs, 20, $leaf);
	my $node = wots_pk(substr($sig, 0, $LEN * $N), $m, $adrs);
	set_type(\$adrs, 2);
	return up($node, $leaf, substr($sig, $LEN * $N), $HP, $adrs);
}

sub fors_pk {
	my ($sig, $md, $adrs) = @_;
	my @idx = base_2b($md, $A, $K);
	my $roots = '';
	for my $i (0 .. $K - 1) {
		my $off = $i * ($A + 1) * $N;
		my $ti = ($i << $A) + $idx[$i];
		set(\$adrs, 24, 0);
		set(\$adrs, 28, $ti);
		my $node = F($adrs, substr($sig, $off, $N));
		$roots .= up($node, $ti, substr($sig, $off + $N, $A * $N), $A, $adrs);
	}
	set_type(\$adrs, 4, 1);
	return T($adrs, $roots);
}

# verify checks $sig over M', the message as FIPS 205 encodes it, by the
# 64-byte public key $pk.
sub verify {
	my ($pk, $mp, $sig) = @_;
	return 0 if length($pk) != 2 * $N || length($sig) != $SIGLEN;
	my ($seed, $root) = (substr($pk, 0, $N), substr($pk, $N));
	$pad256 = $seed . "\0" x (64 - $N);
	$pad512 = $seed . "\0" x (128 - $N);
	my $r = substr($sig, 0, $N);
	my $forslen = $K * ($A + 1) * $N;
	my $digest = sha512($r . $seed . sha512($r . $seed . $root . $mp) . "\0\0\0\0");
	my $md = substr($digest, 0, ($K * $A + 7) >> 3);
	# The tree index has 56 bits, kept in two halves for a 32-bit Perl.
	my ($hi, $lo) = unpack('N N', "\0" . substr($digest, 39, 7));
	my $leaf = ord(substr($digest, 46, 1));
	my $adrs = "\0" x 32;
	substr($adrs, 4, 12) = pack('N N N', 0, $hi, $lo);
	set_type(\$adrs, 3);
	set(\$adrs, 20, $leaf);
	my $node = fors_pk(substr($sig, $N, $forslen), $md, $adrs);
	my $xs = ($LEN + $HP) * $N;
	for my $j (0 .. $D - 1) {
		if ($j > 0) {
			$leaf = $lo & 0xff;
			$lo = (($hi & 0xff) << 24) | ($lo >> 8);
			$hi >>= 8;
		}
		$adrs = "\0" x 32;
		set(\$adrs, 0, $j);
		substr($adrs, 4, 12) = pack('N N N', 0, $hi, $lo);
		$node = xmss_pk($leaf, substr($sig, $N + $forslen + $j * $xs, $xs), $node, $adrs);
	}
	return $node eq $root;
}

sub fail {
	print STDERR "slhdsa-verify: $_[0]\n";
	exit 1;
}

# slurp reads a file, where $_[1] is given at most that many bytes and one more.
sub slurp {
	my ($path, $max) = @_;
	open(my $f, '<:raw', $path) or fail("cannot read $path: $!");
	my $b = '';
	while (!defined $max || length($b) <= $max) {
		my $n = read($f, $b, defined $max ? $max + 1 - length($b) : 65536, length $b);
		defined $n or fail("cannot read $path: $!");
		last if $n == 0;
	}
	return $b;
}

sub main {
	if (@ARGV != 3) {
		print STDERR "usage: slhdsa-verify KEY.pem SIG FILE\n";
		exit 2;
	}
	my ($keyf, $sigf, $msgf) = @ARGV;
	(my $pem = slurp($keyf, 4096)) =~ s/\r//g;
	my $b64 = $pem =~ /\A-----BEGIN PUBLIC KEY-----\n([A-Za-z0-9+\/\n]+=*)\n-----END PUBLIC KEY-----\s*\z/ ? $1 : '';
	$b64 =~ s/\n//g;
	my $der = decode_base64($b64);
	fail("$keyf is not an SLH-DSA-SHA2-256s public key")
		if encode_base64($der, '') ne $b64 || length($der) != length($SPKI) + 2 * $N || substr($der, 0, length $SPKI) ne $SPKI;
	verify(substr($der, length $SPKI), "\0\0" . slurp($msgf), slurp($sigf, $SIGLEN))
		or fail("$msgf is not signed by $keyf");
	print "good SLH-DSA signature\n";
}

main() unless caller;
1;
SLHDSA_VERIFY
}

# macos installs the latest release's tarball for this Mac, checked against
# SHA256SUMS and both its signatures, by the tarball's own setup.sh.
macos() {
	command -v perl >/dev/null 2>&1 || die "no perl to check the release with"
	arch=$(uname -m)
	# A shell under Rosetta says x86_64 on Apple silicon too.
	[ "$(sysctl -n hw.optional.arm64 2>/dev/null)" != 1 ] || arch=arm64
	case $arch in
	arm64) ;;
	x86_64) arch=amd64 ;;
	*) die "$arch has no juist release" ;;
	esac
	rel=${JUIST_RELEASE:-https://github.com/nning/juist/releases/latest/download}
	kit=juist-macos-$arch.tar.gz
	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	for f in "$kit" SHA256SUMS SHA256SUMS.sig SHA256SUMS.slhdsa; do
		curl -fsSL -o "$tmp/$f" "$rel/$f" || die "cannot download $rel/$f"
	done
	echo "$signers" >"$tmp/signers"
	ssh-keygen -Y verify -f "$tmp/signers" -I juist -n juist-release -s "$tmp/SHA256SUMS.sig" <"$tmp/SHA256SUMS" >/dev/null 2>&1 ||
		die "$rel/SHA256SUMS is not signed by juist's release key"
	echo "$slhdsa_key" >"$tmp/slhdsa.pem"
	slhdsa_verify >"$tmp/slhdsa-verify"
	ok=0
	perl "$tmp/slhdsa-verify" "$tmp/slhdsa.pem" "$tmp/SHA256SUMS.slhdsa" "$tmp/SHA256SUMS" >/dev/null 2>&1 || ok=$?
	[ "$ok" -ne 1 ] || die "$rel/SHA256SUMS is not signed by juist's SLH-DSA release key"
	[ "$ok" -eq 0 ] || die "perl cannot check the SLH-DSA signature"
	(cd "$tmp" && grep "  $kit\$" SHA256SUMS | shasum -a 256 -c -s -) || die "$rel/$kit is not the one SHA256SUMS names"
	mkdir "$tmp/kit"
	tar -xzf "$tmp/$kit" -C "$tmp/kit"
	$root sh "$tmp/kit/juist/setup.sh" install "$tmp/kit/juist" </dev/null
	repo=$rel
}

# Nothing may read the terminal's stdin: under curl | sh it is this script.
case $(uname) in
Linux)
	if grep -qx 'ID=steamos' /etc/os-release 2>/dev/null; then
		steamos
	elif command -v apt-get >/dev/null 2>&1; then
		$root install -d -m 755 /etc/apt/keyrings
		get "$repo/key.gpg" "/etc/apt/keyrings/$name.gpg"
		echo "deb [signed-by=/etc/apt/keyrings/$name.gpg] $repo/deb/ ./" | put "/etc/apt/sources.list.d/$name.list"
		$root apt-get update -q </dev/null
		$root env DEBIAN_FRONTEND=noninteractive apt-get install -y -q juist </dev/null
	elif command -v dnf >/dev/null 2>&1; then
		printf '[%s]\nname=%s\nbaseurl=%s/rpm\ngpgcheck=0\nrepo_gpgcheck=1\ngpgkey=%s/key.asc\n' \
			"$name" "$name" "$repo" "$repo" | put "/etc/yum.repos.d/$name.repo"
		$root dnf install -y juist </dev/null
	else
		die "neither apt-get nor dnf here; https://docs.juist.nning.io/en/docs/install/ says how to build juist"
	fi
	;;
Darwin)
	macos
	;;
FreeBSD)
	$root mkdir -p /usr/local/etc/pkg/repos /usr/local/etc/pkg/keys
	get "$repo/freebsd.pub" "/usr/local/etc/pkg/keys/$name.pub"
	printf '%s: {\n  url: "%s/freebsd/${ABI}",\n  signature_type: "pubkey",\n  pubkey: "/usr/local/etc/pkg/keys/%s.pub"\n}\n' \
		"$name" "$repo" "$name" | put "/usr/local/etc/pkg/repos/$name.conf"
	$root env ASSUME_ALWAYS_YES=yes pkg install -r "$name" juist </dev/null
	$root sysrc juistd_enable=YES >/dev/null
	$root service juistd status >/dev/null 2>&1 || $root service juistd start </dev/null
	;;
*)
	die "$(uname) has no juist package"
	;;
esac
echo "juist installed from $repo"
