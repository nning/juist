# juist — developer and CI entry points.
#
# CI (.github/workflows/ci.yml) invokes these same targets, so `make check`
# passing locally means CI passes too. Keep it that way: put new gates here
# first and have the workflow call them.
#
# Run `make` or `make help` for the target list.

GO      ?= go
GOFLAGS ?=

# make's one-letter flags, and whether they make it show rather than run.
MAKE_LETTERS = $(filter-out -%,$(firstword $(MAKEFLAGS)))
MAKE_DRY     = $(strip $(foreach f,n t q,$(findstring $(f),$(MAKE_LETTERS))))

# One toolchain for every target, so a commit builds to the same bytes anywhere
# and local runs match CI's GO_VERSION.
export GOTOOLCHAIN ?= go1.27.5

# Static binaries that need no C toolchain; only the race detector wants cgo.
export CGO_ENABLED ?= 0

# How every shipped binary is built; `make repro` checks it is reproducible.
GOBUILD = CGO_ENABLED=0 $(GO) build $(GOFLAGS) -trimpath

# The linters' versions are pinned in tools/go.mod, so that local runs and CI
# agree and a changed upstream cannot silently alter what the gates check.

# Source directories resolved through the module rather than by walking the
# tree, so unrelated checkouts (agent worktrees under .claude/, vendored
# scratch copies) are never formatted, linted, or tested.
GO_PKG_DIRS = $(shell $(GO) list -f '{{.Dir}}' ./...)

# Where `make build` puts the binaries, and the commands it builds — each is
# ./cmd/<name>, written to $(BUILDDIR)/<name>. A directory rather than the repo
# root so the tree gains one ignorable path instead of one per command, and so
# `clean` is a single rm that cannot reach a source file.
BUILDDIR ?= build
CMDS     ?= juist juistd

# Platforms v1 commits to (docs/05-roadmap.md M39). Building for each catches
# build-tag rot in the embedded Tailscale stack.
CROSS_PLATFORMS ?= linux/amd64 linux/arm64 freebsd/amd64 android/arm64
# Platforms that build but do not ship yet: macOS, until M29, and 32-bit
# Linux, which make deb DEB_ARCH=armhf or i386 builds by hand.
CROSS_UNSHIPPED ?= darwin/arm64 darwin/amd64 linux/arm linux/386

# -count=1 defeats the test cache: several tests here assert on external state
# (open sockets, /proc) that the cache cannot see.
TEST_FLAGS   ?= -count=1 -timeout 15m
COVERPROFILE ?= coverage.out

# Per-target fuzzing budget for the smoke run. The milestone gate is
# `fuzz-long`, which docs/06-verification.md sets at 72 clean CPU-hours per
# input surface.
FUZZTIME ?= 30s

# Wall-clock budget and worker count for one target's `fuzz-long` run. The gate
# is 72 CPU-hours *per input surface*, and the two knobs multiply: 6h x 4
# workers is 24 CPU-hours per target per run, so the corpus reaches the gate
# over three preserved runs. Fuzzing does not run on CI, bar macos.yml's five
# minutes of FuzzServe on darwin — hours per input
# surface is far more hosted-runner time than this project is willing to spend
# — so the gate is run by hand before a milestone closes. Do not run every
# target in one sequential pass on a machine you cannot leave alone for days:
# a fixed iteration order starves the last targets (the trust-layer ones) of
# any time at all, which is how this was found on CI. Prefer `fuzz-one` per
# target, listed by `fuzz-matrix`, each with its own preserved corpus. Match
# the worker count to real cores; more workers than cores buys no throughput.
FUZZLONGTIME    ?= 6h
FUZZLONGWORKERS ?= 4

# The trusted computing base's core is held to a budget; audit-scope places
# every package in or out of the audit (docs/06-verification.md §5, §6).
TCB_BUDGET ?= 8867

.DEFAULT_GOAL := help

.PHONY: help
help: ## Show this help
	@grep -hE '^[a-zA-Z0-9_-]+:.*?## ' $(MAKEFILE_LIST) \
		| sort \
		| awk 'BEGIN {FS = ":.*?## "}; {printf "  \033[36m%-14s\033[0m %s\n", $$1, $$2}'

## --- build ---------------------------------------------------------------

# .PHONY is load-bearing here: the target's name is also $(BUILDDIR)'s, and
# without it make would call `build` up to date the moment the directory exists.
# Deciding what is stale is left to the Go build cache, which knows the
# dependency graph make would have to be told.
# bindir is where the packages build GOOS $(1) and GOARCH $(2)'s binaries:
# build/ itself for this system's, as `build` leaves them, so that go finds
# them up to date and relinks nothing; build/GOOS-GOARCH for another's.
bindir = $(if $(filter $(shell $(GO) env GOOS)/$(shell $(GO) env GOARCH),$(1)/$(2)),$(BUILDDIR),$(BUILDDIR)/$(1)-$(2))

.PHONY: build
build: ## Build the binaries into build/
	@mkdir -p $(BUILDDIR)
	@for c in $(CMDS); do \
		echo "==> $(BUILDDIR)/$$c"; \
		$(GOBUILD) -o $(BUILDDIR)/$$c ./cmd/$$c || exit 1; \
	done

# The man pages are made by the commands themselves, from their own help, so
# they say what the commands say: juist(1) and juistd(8).
MANDIR ?= $(BUILDDIR)/man

.PHONY: commands-page
commands-page: ## Write the handbook's command reference again, from juist's own help
	@for lang in en de; do f=website/content/$$lang/docs/commands.md; \
		{ sed '/^## /,$$d' $$f; $(GO) run $(GOFLAGS) ./cmd/juist __commands; } > $$f.new && mv $$f.new $$f; done

.PHONY: man
man: ## Build the man pages, juist(1) and juistd(8), into build/man
	@mkdir -p $(MANDIR)
	$(GO) run $(GOFLAGS) ./cmd/juist __manpage > $(MANDIR)/juist.1
	$(GO) run $(GOFLAGS) ./cmd/juistd __manpage > $(MANDIR)/juistd.8

# The compile gate, and only that: `go build` over more than one package
# discards what it produces, so this writes no binaries — which is the point,
# since `check` wants to know the tree compiles, not to leave artifacts behind.
# It covers the packages `build` never links in: libraries with no command
# above them, whose first sign of breakage would otherwise be a failing test.
.PHONY: build-test
build-test: ## Compile every package as a check, producing no binaries
	$(GO) build $(GOFLAGS) ./...

.PHONY: cross
cross: ## Compile for every v1 target platform, macOS and 32-bit Linux
	@for p in $(CROSS_PLATFORMS) $(CROSS_UNSHIPPED); do \
		echo "==> $$p"; \
		CGO_ENABLED=0 GOOS=$${p%/*} GOARCH=$${p#*/} $(GO) build $(GOFLAGS) ./... || exit 1; \
	done
	@echo "==> FreeBSD's manual pages, here"; $(GO) build $(GOFLAGS) -tags freebsdman ./cmd/...
	@echo "==> darwin's tests, which run nowhere"; CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) vet $(GOFLAGS) ./...

# HEAD built twice, from two paths and once with an empty build cache, so
# neither the checkout's location nor a cached object can hide a difference.
.PHONY: repro
repro: ## Fail unless HEAD builds to the same binaries twice
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	git clone -q . "$$tmp/a"; git clone -q . "$$tmp/elsewhere/b"; \
	for c in $(CMDS); do \
		(cd "$$tmp/a" && $(GOBUILD) -o "$$tmp/out-a/$$c" ./cmd/$$c); \
		(cd "$$tmp/elsewhere/b" && GOCACHE="$$tmp/cache" $(GOBUILD) -o "$$tmp/out-b/$$c" ./cmd/$$c); \
		cmp -s "$$tmp/out-a/$$c" "$$tmp/out-b/$$c" || { echo "repro: two builds of $$c differ"; exit 1; }; \
		echo "==> $$c reproducible"; \
	done

## --- test ----------------------------------------------------------------

.PHONY: test
test: ## Run tests
	$(GO) test $(GOFLAGS) ./... $(TEST_FLAGS)

.PHONY: test-race
test-race: ## Run tests under the race detector
	CGO_ENABLED=1 $(GO) test $(GOFLAGS) ./... $(TEST_FLAGS) -race

# The packages whose tests the host's network features gate
# (internal/nettest), run with the gates required: what make ci-vm runs of
# make check where this host's stamp says it passed.
HOST_NET_PKGS = $(shell $(GO) list -test -f '{{if .ForTest}}{{.ForTest}} {{join .Deps " "}}{{end}}' ./... | \
	awk '/ github.com\/nning\/juist\/internal\/nettest( |$$)/ {print $$1}')

.PHONY: test-host-net
test-host-net: ## Run the tests gated on the host's network features, the gates required
	JUIST_REQUIRE_HOST_NET=1 CGO_ENABLED=1 $(GO) test $(GOFLAGS) $(sort $(HOST_NET_PKGS)) $(TEST_FLAGS) -race

.PHONY: test-desktop
test-desktop: ## Run juist tray's tests on a D-Bus of their own, dbus-daemon required
	JUIST_REQUIRE_DBUS=1 CGO_ENABLED=1 $(GO) test $(GOFLAGS) ./internal/tray $(TEST_FLAGS) -race

# The privileged tests — M3a's real device and netns harness, and M3b's NAT
# matrix on top of it (conn/osplumbing_test.go, conn/netns*_linux_test.go) —
# need root, /dev/net/tun, iproute2 and iptables, and skip without them — which
# `test` and `cover` do silently. This target runs them
# alone, verbosely, with the skip turned into a failure, so a machine that
# cannot create a device or a namespace reports red rather than green. Run it
# under sudo; `go` is resolved before privileges change, and the module and
# build caches stay with the invoking user. The netns harness re-executes its
# own test binary inside each namespace, which a compiled one is as much as
# `go test`'s: test-os-plumbing-sudo relies on that.
PLUMBING_TESTS = ^(TestRealDevicePlumbsOverlayIntoHost|TestNetns.*)$$

.PHONY: test-os-plumbing
test-os-plumbing: ## Run the privileged real-device and netns tests (use sudo)
	JUIST_REQUIRE_OS_PLUMBING=1 $(GO) test $(GOFLAGS) ./conn $(TEST_FLAGS) -v \
		-run '$(PLUMBING_TESTS)'

# The same tests compiled as the invoking user and only the binary run as
# root, so no root-owned file lands in the user's Go caches — which running
# `go` itself under sudo does on a desktop.
.PHONY: test-os-plumbing-sudo
test-os-plumbing-sudo: ## Build the privileged tests as you, run them with sudo
	$(GO) test $(GOFLAGS) -c -o $(abspath $(BUILDDIR))/conn.test ./conn
	cd conn && sudo JUIST_REQUIRE_OS_PLUMBING=1 $(abspath $(BUILDDIR))/conn.test \
		-test.count=1 -test.timeout=15m -test.v -test.run '$(PLUMBING_TESTS)'

# What each path through the tunnel carries, by iperf3 in the netns lab:
# numbers for docs/12-validating.md rather than a gate.
.PHONY: throughput
throughput: ## Measure each path's throughput with iperf3 in the netns lab (needs sudo, iperf3)
	$(GO) test $(GOFLAGS) -c -o $(abspath $(BUILDDIR))/conn.test ./conn
	cd conn && sudo JUIST_THROUGHPUT=1 JUIST_REQUIRE_OS_PLUMBING=1 $(abspath $(BUILDDIR))/conn.test \
		-test.count=1 -test.timeout=10m -test.v -test.run '^TestNetnsThroughput$$'

# Every package's tests, built here for FreeBSD and run on a FreeBSD host as
# root, the OS plumbing required. FREEBSD_SSH reaches it; the default is a
# qemu VM with its ssh forwarded to 2222, as docs/12-validating.md sets up.
FREEBSD_SSH ?= ssh -o StrictHostKeyChecking=no -o UserKnownHostsFile=/dev/null -o LogLevel=ERROR -p 2222 root@127.0.0.1

# HEAD built here and on a FreeBSD host (FREEBSD_SSH), for Linux and FreeBSD:
# two builders on two systems making the same bytes.
.PHONY: repro-freebsd
repro-freebsd: ## Fail unless a FreeBSD host builds HEAD to the same binaries as this one
	sh packaging/freebsd/repro.sh "$(GO)" "$(FREEBSD_SSH)" "$(GOTOOLCHAIN)"

# The interop lab, interop/: a Debian and a FreeBSD VM in qemu with the
# packages, each the other's exit node and subnet router. KVM where /dev/kvm
# opens, TCG, far slower, elsewhere; the images are fetched into
# INTEROP_CACHE once and checked against their pinned sums.
INTEROP_CACHE ?= $(HOME)/.cache/juist-interop
# The lab's pairs of VMs that run at once, 2 GiB each VM: 1 runs one after
# the other.
INTEROP_PAIRS ?= 2
# make ci-vm sets -failfast: a part that failed ends the lab.
INTEROP_FLAGS ?=
# The browser the lab fetches over HTTP/3 with, headless.
INTEROP_CHROME ?= $(firstword $(shell command -v chromium chromium-browser google-chrome chrome 2>/dev/null))

# The last done milestone, which the lab upgrades Debian and FreeBSD from:
# the previous release. Its packages are built once per commit, toolchain
# and FreeBSD release, into PREVTOP, as its own Makefile builds them in an
# environment that holds none of this make's variables but FREEBSD_ABI.
PREVIOUS ?= $(shell git rev-list -1 -E --grep='^M[0-9]+:? done' HEAD 2>/dev/null)
PREVTOP  ?= $(INTEROP_CACHE)/previous/$(shell git rev-parse --short=12 $(PREVIOUS) 2>/dev/null)-$(GOTOOLCHAIN)-freebsd$(word 2,$(subst :, ,$(FREEBSD_ABI)))

.PHONY: previous
previous: ## Build the last done milestone's .deb and FreeBSD package, which make interop upgrades from
	@test -n "$(PREVIOUS)" || { echo "previous: no done milestone in this history"; exit 1; }
	@if [ -n "$(MAKE_DRY)" ]; then echo "==> the previous release, built into $(PREVTOP) unless there"; exit 0; fi; \
	if [ -f $(PREVTOP)/built ]; then echo "==> the previous release, $$(git rev-parse --short $(PREVIOUS)), in $(PREVTOP)"; exit 0; fi; \
	set -e; mkdir -p $(dir $(PREVTOP)); tmp=$$(mktemp -d $(PREVTOP).XXXXXX); trap 'rm -rf "$$tmp"' EXIT; \
	git clone -q --shared --no-checkout . $$tmp/src; git -C $$tmp/src checkout -q --detach $(PREVIOUS); \
	commit=$$(git rev-parse --short $(PREVIOUS)); \
	stamp=$$(TZ=UTC git log -1 --format=%cd --date=format-local:%Y%m%d%H%M%S $(PREVIOUS)); \
	clean="env -i PATH=$$PATH HOME=$$HOME TMPDIR=$${TMPDIR:-/tmp} GOTOOLCHAIN=$(GOTOOLCHAIN) CGO_ENABLED=$(CGO_ENABLED)"; \
	$$clean $(MAKE) -C $$tmp/src deb DEBTOP=$$tmp/deb BUILDDIR=$$tmp/build VERSION_DIRTY= RPM_DIRTY= RPM_COMMIT=$$commit RPM_STAMP=$$stamp; \
	$$clean $(MAKE) -C $$tmp/src pkg-freebsd FREEBSD_ABI=$(FREEBSD_ABI) BUILDDIR=$$tmp/build VERSION_DIRTY= RPM_DIRTY= RPM_COMMIT=$$commit RPM_STAMP=$$stamp; \
	rm -rf $$tmp/src; touch $$tmp/built; mv -T $$tmp $(PREVTOP) 2>/dev/null || test -f $(PREVTOP)/built

# What the lab installs; make ci-vm builds it while the VM tests.
.PHONY: interop-packages
interop-packages: deb previous pkg-freebsd image ## Build what make interop installs

.PHONY: interop
interop: interop-packages ## Run the Linux/FreeBSD lab in qemu, without root (needs qemu, xz, ssh, Chrome)
	@$(MAKE) --no-print-directory interop-run

# The lab on the packages interop-packages left.
.PHONY: interop-run
interop-run:
	cd interop && JUIST_INTEROP_WORK=$(abspath $(BUILDDIR))/interop \
		JUIST_INTEROP_DEB=$$(find $(DEBTOP) -maxdepth 1 -name '*.deb') \
		JUIST_INTEROP_PREVIOUS_DEB=$$(find $(PREVTOP)/deb -maxdepth 1 -name '*.deb') \
		JUIST_INTEROP_PREVIOUS_PKG=$$(find $(PREVTOP)/build/freebsd -name '*.pkg' 2>/dev/null) \
		JUIST_INTEROP_PKG=$$(find $(abspath $(BUILDDIR))/freebsd -name '*.pkg') \
		JUIST_INTEROP_IMAGE=$$(find $(abspath $(BUILDDIR))/image -name 'juist-*-$(IMAGE_ARCH).tar' | head -1) \
		JUIST_INTEROP_CACHE=$(INTEROP_CACHE) JUIST_INTEROP_CHROME=$(INTEROP_CHROME) GO=$(GO) \
		$(GO) test $(GOFLAGS) -tags interop -count=1 -timeout 150m -parallel $(INTEROP_PAIRS) $(INTEROP_FLAGS) -v .

# agg renders the cast as a GIF: https://github.com/asciinema/agg
AGG       ?= agg
AGG_FLAGS ?= --font-size 14

.PHONY: demo
demo: deb pkg-freebsd ## Record the README's demo in the lab, into website/static/demo.{cast,gif}
	cd interop && JUIST_INTEROP_WORK=$(abspath $(BUILDDIR))/demo \
		JUIST_INTEROP_DEB=$$(find $(DEBTOP) -maxdepth 1 -name '*.deb') \
		JUIST_INTEROP_PKG=$$(find $(abspath $(BUILDDIR))/freebsd -name '*.pkg') \
		JUIST_INTEROP_CACHE=$(INTEROP_CACHE) JUIST_DEMO_CAST=$(abspath website/static/demo.cast) GO=$(GO) \
		$(GO) test $(GOFLAGS) -tags interop -count=1 -timeout 60m -run TestDemo -v .
	$(AGG) $(AGG_FLAGS) --theme asciinema website/static/demo.cast website/static/demo.gif

.PHONY: video
video: ## Render the tour, from the demo's cast and the app's screenshots, into website/static/tour.{mp4,webm,jpg} (needs Chrome, ffmpeg)
	cd website/video && $(GO) run . -chrome $(INTEROP_CHROME) -out $(abspath website/static)
	ffmpeg -v error -y -ss 20 -i website/static/tour.mp4 -frames:v 1 -q:v 3 website/static/tour.jpg

# The website under load: visitors as browsers come, LOAD_RATE a second for
# LOAD_FOR. load-site loads its server alone, here; load-lab loads it in the
# lab behind an ingress and the tunnel, as it is published.
LOAD_RATE ?= 20
LOAD_FOR  ?= 90s

.PHONY: load-site
load-site: ## Load the website's server alone, here
	$(MAKE) -C website site
	cd website && $(GO) build -o $(abspath $(BUILDDIR))/site-server ./server
	$(GO) build -o $(BUILDDIR)/probe ./interop/probe
	@$(BUILDDIR)/site-server -root $(abspath $(BUILDDIR))/site -addr 127.0.0.1:18181 2>/dev/null & pid=$$!; \
	trap 'kill $$pid' EXIT; sleep 1; \
	$(BUILDDIR)/probe visitors -rate $(LOAD_RATE) -for $(LOAD_FOR) -hold 30s http://127.0.0.1:18181/en/

.PHONY: load-lab
load-lab: deb pkg-freebsd ## Load the website in the lab, through an ingress and the tunnel (qemu)
	$(MAKE) -C website site
	tar -czf $(BUILDDIR)/site.tgz -C $(BUILDDIR) site
	cd website && GOOS=linux GOARCH=amd64 CGO_ENABLED=0 $(GO) build -o $(abspath $(BUILDDIR))/site-server-linux ./server
	cd interop && JUIST_INTEROP_WORK=$(abspath $(BUILDDIR))/load \
		JUIST_INTEROP_DEB=$$(find $(DEBTOP) -maxdepth 1 -name '*.deb') \
		JUIST_INTEROP_PKG=$$(find $(abspath $(BUILDDIR))/freebsd -name '*.pkg') \
		JUIST_INTEROP_CACHE=$(INTEROP_CACHE) GO=$(GO) \
		JUIST_LOAD_SITE=$(abspath $(BUILDDIR))/site.tgz JUIST_LOAD_SERVER=$(abspath $(BUILDDIR))/site-server-linux \
		JUIST_LOAD_RATE=$(LOAD_RATE) JUIST_LOAD_FOR=$(LOAD_FOR) \
		$(GO) test $(GOFLAGS) -tags interop -count=1 -timeout 60m -run TestLoad -v .

# Pebble is Let's Encrypt's test CA. It runs on this machine alone; nothing
# here talks to a real CA.
PEBBLE_VERSION ?= v2.10.1

.PHONY: test-acme
test-acme: ## Run the TLS terminator against Pebble, an ACME CA of its own
	GOBIN=$(abspath $(BUILDDIR)) $(GO) install github.com/letsencrypt/pebble/v2/cmd/pebble@$(PEBBLE_VERSION)
	JUIST_PEBBLE=$(abspath $(BUILDDIR))/pebble $(GO) test $(GOFLAGS) $(TEST_FLAGS) -run TestACertificateFromPebble -v ./internal/terminator

.PHONY: test-freebsd
test-freebsd: ## Run every test on a FreeBSD host over ssh, as root (FREEBSD_SSH)
	sh packaging/freebsd/test.sh "$(GO)" "$(FREEBSD_SSH)"

.PHONY: cover
cover: ## Run race tests with coverage, print a summary
	CGO_ENABLED=1 $(GO) test $(GOFLAGS) ./... $(TEST_FLAGS) -race \
		-covermode=atomic -coverprofile=$(COVERPROFILE)
	@$(GO) tool cover -func=$(COVERPROFILE) | tail -n 1

.PHONY: cover-html
cover-html: cover ## Open the coverage report in a browser
	$(GO) tool cover -html=$(COVERPROFILE)

.PHONY: fuzz
fuzz: ## Smoke-run every fuzz target for FUZZTIME
	@found=0; \
	for pkg in $$($(GO) list ./...); do \
		for target in $$($(GO) test -list '^Fuzz' $$pkg 2>/dev/null | grep '^Fuzz' || true); do \
			found=1; \
			echo "==> $$pkg $$target ($(FUZZTIME))"; \
			$(GO) test $$pkg -run '^$$' -fuzz "^$$target$$" -fuzztime $(FUZZTIME) || exit 1; \
		done; \
	done; \
	if [ $$found -eq 0 ]; then \
		echo "no fuzz targets yet; see docs/06-verification.md for the planned ones"; \
	fi

.PHONY: fuzz-long
fuzz-long: ## Run the milestone fuzz gate over every target in turn (long; local use)
	@for pkg in $$($(GO) list ./...); do \
		for target in $$($(GO) test -list '^Fuzz' $$pkg 2>/dev/null | grep '^Fuzz' || true); do \
			$(MAKE) --no-print-directory fuzz-one FUZZPKG=$$pkg FUZZTARGET=$$target || exit 1; \
		done; \
	done

.PHONY: fuzz-one
fuzz-one: ## Fuzz one target: make fuzz-one FUZZPKG=<import path> FUZZTARGET=<FuzzName>
	@test -n "$(FUZZPKG)" || { echo "fuzz-one: set FUZZPKG to a package import path"; exit 2; }
	@test -n "$(FUZZTARGET)" || { echo "fuzz-one: set FUZZTARGET to a Fuzz function name"; exit 2; }
	@echo "==> $(FUZZPKG) $(FUZZTARGET) ($(FUZZLONGTIME) x $(FUZZLONGWORKERS) workers)"
	$(GO) test $(FUZZPKG) -run '^$$' -fuzz "^$(FUZZTARGET)$$" \
		-fuzztime $(FUZZLONGTIME) -parallel $(FUZZLONGWORKERS)

# fuzz-matrix emits the fuzz targets as a compact JSON array, one object per
# target: {"pkg","target","name"}. Use it to drive the gate one target at a
# time rather than the sequential pass `fuzz-long` makes; "name" is a
# slash-free label suitable for a per-target corpus directory.
.PHONY: fuzz-matrix
fuzz-matrix: ## Emit the fuzz targets as a JSON matrix (one object per target)
	@first=1; printf '['; \
	for pkg in $$($(GO) list ./...); do \
		for target in $$($(GO) test -list '^Fuzz' $$pkg 2>/dev/null | grep '^Fuzz' || true); do \
			[ $$first -eq 1 ] || printf ','; first=0; \
			printf '{"pkg":"%s","target":"%s","name":"%s-%s"}' \
				"$$pkg" "$$target" "$$(basename $$pkg)" "$$target"; \
		done; \
	done; \
	printf ']\n'

# The formal models (models/, docs/12-validating.md): ProVerif for the
# protocols, TLA+ checked by TLC for the log. By hand, as fuzz-long is.
PROVERIF  ?= proverif
JAVA      ?= java
TLA2TOOLS ?= $(HOME)/.local/share/tla/tla2tools.jar

.PHONY: models
models: ## Run the formal models and fail on an outcome models/expected does not hold (needs ProVerif, a JDK, TLA2TOOLS)
	@PROVERIF="$(PROVERIF)" JAVA="$(JAVA)" TLA2TOOLS="$(TLA2TOOLS)" JOBS="$(or $(JOBS),1)" ONLY="$(ONLY)" sh models/run.sh

.PHONY: model-traces
model-traces: ## Write the log model's traces anew, which trust/log's tests replay (needs a JDK, TLA2TOOLS)
	@JAVA="$(JAVA)" TLA2TOOLS="$(TLA2TOOLS)" sh models/traces.sh

.PHONY: repro-packages
repro-packages: ## Fail unless HEAD builds to the same .deb, FreeBSD package and, with rpmbuild, RPM twice
	@set -e; tmp=$$(mktemp -d); trap 'rm -rf "$$tmp"' EXIT; \
	git clone -q . "$$tmp/a"; git clone -q . "$$tmp/elsewhere/b"; \
	targets="deb pkg-freebsd"; ! command -v $(RPMBUILD) >/dev/null 2>&1 || targets="$$targets rpm"; \
	$(MAKE) -s -C "$$tmp/a" $$targets >/dev/null; \
	GOCACHE="$$tmp/cache" $(MAKE) -s -C "$$tmp/elsewhere/b" $$targets >/dev/null; \
	for f in $$(cd "$$tmp/a/build" && find deb freebsd rpm/RPMS -name '*.deb' -o -name '*.pkg' -o -name '*.rpm' 2>/dev/null); do \
		cmp -s "$$tmp/a/build/$$f" "$$tmp/elsewhere/b/build/$$f" || { echo "repro-packages: two builds of $$f differ"; exit 1; }; \
		echo "==> $${f##*/} reproducible"; \
	done

.PHONY: tcb
tcb: ## Report the core's and the audit scope's sizes; fail past the core's budget or on an unplaced package
	@sh ci/tcb.sh "$(GO)" audit-scope $(TCB_BUDGET)

## --- android -------------------------------------------------------------

# The app (android/) is Kotlin around the core in ./mobile, which gomobile
# binds into an AAR for the phone and the emulator. Needs a JDK and the
# Android SDK and NDK: ANDROID_HOME, and ANDROID_NDK_HOME or the NDK in it.
ANDROID_AAR    = $(BUILDDIR)/android/juist-core.aar
ANDROID_API    ?= 31
ANDROID_TARGET ?= android/arm64,android/amd64
GRADLE          = cd android && ./gradlew --no-daemon -q

.PHONY: android-core
android-core: ## Bind the core in ./mobile into an AAR for the Android app
	@mkdir -p $(BUILDDIR)/tools $(BUILDDIR)/android/assets
	$(GO) build -o $(BUILDDIR)/tools/ golang.org/x/mobile/cmd/gomobile golang.org/x/mobile/cmd/gobind
	PATH="$(abspath $(BUILDDIR)/tools):$$PATH" CGO_ENABLED=1 $(BUILDDIR)/tools/gomobile bind -target $(ANDROID_TARGET) \
		-androidapi $(ANDROID_API) -javapkg io.juist -trimpath \
		-ldflags="-s -w -buildid= -X github.com/nning/juist/daemon.stampedVersion=$$(sh packaging/version.sh go)" \
		-o $(ANDROID_AAR) ./mobile
	@cat THIRD_PARTY_LICENSES "$$($(GO) list -m -f '{{.Dir}}' golang.org/x/mobile)/LICENSE" \
		android/THIRD_PARTY_NOTICES > $(BUILDDIR)/android/assets/licenses.txt

.PHONY: android
android: android-core ## Build the Android app's debug and release APKs into android/app/build
	$(GRADLE) assembleDebug assembleRelease

.PHONY: android-check
android-check: android-core ## Test the Android app: unit and screenshot tests, and lint
	$(GRADLE) testDebugUnitTest verifyRoborazziDebug lintDebug

.PHONY: android-screenshots
android-screenshots: android-core ## Record the Android app's screenshots anew, into android/app/screenshots and website/video/phone
	$(GRADLE) recordRoborazziDebug

# `make android-idle` boots the AVD juist where no device is attached, and
# runs each scenario for IDLE_MINUTES (35) with the screen off beside ten
# members, one restarting every 3 minutes: about 50 minutes a scenario, up to
# 5 more without a relay, where a member pings the phone until its next check,
# logged to build/idle.
# `make android-smoke` is Android's part of the interop matrix, in the AVD
# juist where no device is attached.
.PHONY: android-smoke
android-smoke: android-core ## Join the Android app in the emulator and check its paths (needs the AVD juist)
	$(GRADLE) assembleDebug
	$(GO) run ./ci/idle -scenarios smoke

.PHONY: android-idle
android-idle: android-core ## Measure the Android app idling in the emulator; fail past its budget (needs the AVD juist)
	$(GRADLE) assembleDebug
	$(GO) run ./ci/idle $(if $(IDLE_MINUTES),-minutes $(IDLE_MINUTES)) $(if $(IDLE),-scenarios "$(IDLE)")

## --- packaging -----------------------------------------------------------

# `make rpm` builds an installable package from binaries this Makefile
# compiles, rather than from source inside the build root, so it needs no Go
# toolchain and no network there. Every package's version is version.sh's,
# which follows the release tag vX.Y.Z as `juist version` does; a build between
# releases carries the commit's UTC time, which is what sorts it.
RPMBUILD    ?= rpmbuild
RPM_NAME    ?= juist
RPMTOP      ?= $(abspath $(BUILDDIR)/rpm)
# A tree with changes, untracked files included, carries the build's time too,
# so two builds of one commit's changes still sort, one after the other.
# Expanded once, so the name of the package and its metadata agree.
ifeq ($(origin VERSION_DIRTY),undefined)
VERSION_DIRTY := $(shell [ -n "$$(git status --porcelain 2>/dev/null)" ] && date -u +%Y%m%d%H%M%S)
endif
version      = $(shell sh packaging/version.sh $(1) $(VERSION_DIRTY))
RPM_VERSION ?= $(call version,rpm-version)
RPM_RELEASE ?= $(call version,rpm-release)

# juist's own; THIRD_PARTY_LICENSES holds those of what it links.
RPM_LICENSE ?= BSD-3-Clause

.PHONY: rpm
rpm: ## Build an installable RPM into build/rpm/RPMS (needs rpmbuild)
	@command -v $(RPMBUILD) >/dev/null 2>&1 || { \
		echo "$(RPMBUILD) not found. On Fedora:"; \
		echo "  sudo dnf install rpm-build systemd-rpm-macros"; \
		exit 1; }
	@rm -rf $(RPMTOP)
	@mkdir -p $(RPMTOP)/SOURCES $(RPMTOP)/SPECS $(RPMTOP)/BUILD $(RPMTOP)/RPMS
	@set -e; stage=$(RPMTOP)/stage/$(RPM_NAME)-$(RPM_VERSION); mkdir -p $$stage; \
	for c in $(CMDS); do \
		echo "==> $$c"; \
		$(GOBUILD) -o $(BUILDDIR)/$$c ./cmd/$$c; \
		cp $(BUILDDIR)/$$c $$stage/$$c; \
	done; \
	$(BUILDDIR)/juist __manpage > $$stage/juist.1; \
	$(BUILDDIR)/juistd __manpage > $$stage/juistd.8; \
	cp packaging/systemd/juistd.service packaging/systemd/juistd@.service packaging/systemd/juist-ingress.service \
		packaging/systemd/juist-ingress-ports.path packaging/systemd/juist-ingress-ports.service \
		packaging/systemd/juist-serve.service packaging/systemd/juist-serve.path \
		packaging/systemd/juist-upgrade@.service packaging/systemd/juist-upgrade@.timer README.md LICENSE THIRD_PARTY_LICENSES packaging/firewall.sh packaging/instances.sh packaging/exit-node.sh \
		packaging/ingress.sh packaging/serve.sh packaging/relay.sh packaging/resolv.sh packaging/polkit/juist.rules \
		packaging/firewalld/juist.xml packaging/firewalld/juist-relay.xml packaging/firewalld/juist-relay-443.xml \
		packaging/firewalld/juist-ingress.xml \
		packaging/firewalld/juist-invite.xml packaging/completions/juist.bash \
		packaging/completions/_juist packaging/completions/juist.fish $$stage/; \
	tar -czf $(RPMTOP)/SOURCES/$(RPM_NAME)-$(RPM_VERSION).tar.gz \
		-C $(RPMTOP)/stage $(RPM_NAME)-$(RPM_VERSION)
	@cp packaging/rpm/juist.sysusers $(RPMTOP)/SOURCES/
	@cp packaging/rpm/juist.spec $(RPMTOP)/SPECS/
	SOURCE_DATE_EPOCH=$$(git log -1 --format=%ct 2>/dev/null || date +%s) \
	$(RPMBUILD) --define "_topdir $(RPMTOP)" \
		--define "ver $(RPM_VERSION)" \
		--define "rel $(RPM_RELEASE)" \
		--define "license_tag $(RPM_LICENSE)" \
		-bb $(RPMTOP)/SPECS/juist.spec
	@find $(RPMTOP)/RPMS -name '*.rpm'

# `make deb` is the same package for Debian and Ubuntu, assembled with
# dpkg-deb from binaries this Makefile compiles, so it needs neither debhelper
# nor root: --root-owner-group records root ownership without fakeroot.
# DEB_ARCH picks the target and GOARCH follows it, so `make deb DEB_ARCH=arm64`
# cross-builds.
DEBTOP      ?= $(abspath $(BUILDDIR)/deb)
DEB_ARCH    ?= $(shell dpkg --print-architecture 2>/dev/null || $(GO) env GOARCH)
DEB_VERSION ?= $(call version,deb)
DEB_GOARCH   = $(or $(DEB_GOARCH_$(DEB_ARCH)),$(error DEB_ARCH=$(DEB_ARCH) is not a target this Makefile knows))
DEB_GOARCH_amd64 = amd64
DEB_GOARCH_arm64 = arm64
DEB_GOARCH_armhf = arm
DEB_GOARCH_i386  = 386

.PHONY: deb
deb: ## Build an installable .deb for Debian and Ubuntu into build/deb (needs dpkg-deb)
	@command -v dpkg-deb >/dev/null 2>&1 || { \
		echo "dpkg-deb not found; it ships with dpkg on Debian and Ubuntu"; exit 1; }
	@rm -rf $(DEBTOP)
	@set -e; root=$(DEBTOP)/root; bin=$(call bindir,linux,$(DEB_GOARCH)); \
	for c in $(CMDS); do \
		echo "==> $$c ($(DEB_ARCH))"; \
		GOOS=linux GOARCH=$(DEB_GOARCH) $(GOBUILD) -o $$bin/$$c ./cmd/$$c; \
		install -D -m 0755 $$bin/$$c $$root/usr/bin/$$c; \
	done; \
	for u in juistd.service juistd@.service juist-ingress.service juist-serve.service; do \
		install -D -m 0644 packaging/systemd/$$u $$root/usr/lib/systemd/system/$$u; \
		sed -i 's|^ExecStart=/usr/local/bin/juistd |ExecStart=/usr/bin/juistd |' $$root/usr/lib/systemd/system/$$u; \
		grep -q '^ExecStart=/usr/bin/juistd ' $$root/usr/lib/systemd/system/$$u; \
	done; \
	for u in juist-serve.path juist-ingress-ports.path juist-ingress-ports.service; do \
		install -D -m 0644 packaging/systemd/$$u $$root/usr/lib/systemd/system/$$u; \
	done; \
	for u in juist-upgrade@.service juist-upgrade@.timer; do \
		install -D -m 0644 packaging/systemd/$$u $$root/usr/lib/systemd/user/$$u; \
	done; \
	install -D -m 0644 packaging/rpm/juist.sysusers $$root/usr/lib/sysusers.d/juist.conf; \
	install -D -m 0644 README.md $$root/usr/share/doc/juist/README.md; \
	install -D -m 0644 LICENSE $$root/usr/share/doc/juist/copyright; \
	install -D -m 0644 THIRD_PARTY_LICENSES $$root/usr/share/doc/juist/THIRD_PARTY_LICENSES; \
	install -d -m 0755 $$root/usr/share/man/man1 $$root/usr/share/man/man8; \
	for m in juist.1 juistd.8; do \
		c=$${m%.*}; out=$$root/usr/share/man/man$${m#*.}/$$m; \
		if [ "$$bin" = "$(BUILDDIR)" ]; then $$bin/$$c __manpage > $$out; \
		else vcs=; $(GO) version -m $$bin/$$c | grep -q vcs= && vcs=-buildvcs=true; \
			$(GO) run $$vcs $(GOFLAGS) ./cmd/$$c __manpage > $$out; fi; \
	done; \
	gzip -9n $$root/usr/share/man/man1/juist.1 $$root/usr/share/man/man8/juistd.8; \
	install -D -m 0755 packaging/firewall.sh $$root/usr/lib/juist/firewall.sh; \
	install -D -m 0755 packaging/instances.sh $$root/usr/lib/juist/instances.sh; \
	install -D -m 0755 packaging/exit-node.sh $$root/usr/lib/juist/exit-node.sh; \
	install -D -m 0755 packaging/ingress.sh $$root/usr/lib/juist/ingress.sh; \
	install -D -m 0755 packaging/serve.sh $$root/usr/lib/juist/serve.sh; \
	install -D -m 0755 packaging/relay.sh $$root/usr/lib/juist/relay.sh; \
	install -D -m 0755 packaging/resolv.sh $$root/usr/lib/juist/resolv.sh; \
	install -D -m 0755 packaging/sysext.sh $$root/usr/lib/juist/sysext.sh; \
	install -D -m 0644 packaging/polkit/juist.rules $$root/usr/share/polkit-1/rules.d/60-juist.rules; \
	install -D -m 0644 packaging/polkit/juist.pkla $$root/usr/lib/juist/juist.pkla; \
	for f in juist juist-relay juist-relay-443 juist-invite juist-ingress; do \
		install -D -m 0644 packaging/firewalld/$$f.xml $$root/usr/lib/firewalld/services/$$f.xml; \
	done; \
	install -D -m 0644 packaging/ufw/juist $$root/etc/ufw/applications.d/juist; \
	install -D -m 0644 packaging/dhclient/juist $$root/etc/dhcp/dhclient-enter-hooks.d/juist; \
	install -D -m 0644 packaging/apparmor/juist $$root/etc/apparmor.d/abstractions/nameservice.d/juist; \
	install -D -m 0644 packaging/completions/juist.bash $$root/usr/share/bash-completion/completions/juist; \
	install -D -m 0644 packaging/completions/_juist $$root/usr/share/zsh/vendor-completions/_juist; \
	install -D -m 0644 packaging/completions/juist.fish $$root/usr/share/fish/vendor_completions.d/juist.fish; \
	install -d -m 0755 $$root/DEBIAN; \
	install -m 0755 packaging/deb/postinst packaging/deb/prerm packaging/deb/postrm $$root/DEBIAN/; \
	printf '%s\n' /etc/ufw/applications.d/juist /etc/dhcp/dhclient-enter-hooks.d/juist \
		/etc/apparmor.d/abstractions/nameservice.d/juist > $$root/DEBIAN/conffiles; \
	install -m 0644 packaging/deb/triggers $$root/DEBIAN/; \
	size=$$(sh packaging/deb/installed-size $$root); \
	sed -e 's|@VERSION@|$(DEB_VERSION)|' -e 's|@ARCH@|$(DEB_ARCH)|' -e "s|@SIZE@|$$size|" \
		packaging/deb/control.in > $$root/DEBIAN/control; \
	t=$$(git log -1 --format=%ct 2>/dev/null || date +%s); \
	find $$root -exec touch -h -d @$$t {} +; \
	SOURCE_DATE_EPOCH=$$t dpkg-deb --root-owner-group -Zxz --build $$root $(DEBTOP)/juist_$(DEB_VERSION)_$(DEB_ARCH).deb >/dev/null
	@find $(DEBTOP) -maxdepth 1 -name '*.deb'

# `make stage-systemd` lays out the RPM's files, the docs and manual-install.sh
# under build/systemd/root, which make install installs where no package
# manager serves.
SYSTEMDTOP ?= $(abspath $(BUILDDIR)/systemd)

.PHONY: stage-systemd
stage-systemd: ## Lay out juist's files for a systemd host without apt, dnf or pkg in build/systemd/root
	@rm -rf $(SYSTEMDTOP)
	@set -e; root=$(SYSTEMDTOP)/root; \
	for c in $(CMDS); do \
		echo "==> $$c"; \
		$(GOBUILD) -o $(BUILDDIR)/$$c ./cmd/$$c; \
		install -D -m 0755 $(BUILDDIR)/$$c $$root/usr/bin/$$c; \
	done; \
	for u in juistd.service juistd@.service juist-ingress.service juist-serve.service; do \
		install -D -m 0644 packaging/systemd/$$u $$root/usr/lib/systemd/system/$$u; \
		sed -i 's|^ExecStart=/usr/local/bin/juistd |ExecStart=/usr/bin/juistd |' $$root/usr/lib/systemd/system/$$u; \
		grep -q '^ExecStart=/usr/bin/juistd ' $$root/usr/lib/systemd/system/$$u; \
	done; \
	for u in juist-serve.path juist-ingress-ports.path juist-ingress-ports.service; do \
		install -D -m 0644 packaging/systemd/$$u $$root/usr/lib/systemd/system/$$u; \
	done; \
	for u in juist-upgrade@.service juist-upgrade@.timer; do \
		install -D -m 0644 packaging/systemd/$$u $$root/usr/lib/systemd/user/$$u; \
	done; \
	install -D -m 0644 packaging/rpm/juist.sysusers $$root/usr/lib/sysusers.d/juist.conf; \
	install -D -m 0644 README.md $$root/usr/share/doc/juist/README.md; \
	install -D -m 0644 LICENSE $$root/usr/share/doc/juist/copyright; \
	install -D -m 0644 THIRD_PARTY_LICENSES $$root/usr/share/doc/juist/THIRD_PARTY_LICENSES; \
	install -d -m 0755 $$root/usr/share/man/man1 $$root/usr/share/man/man8; \
	$(BUILDDIR)/juist __manpage > $$root/usr/share/man/man1/juist.1; \
	$(BUILDDIR)/juistd __manpage > $$root/usr/share/man/man8/juistd.8; \
	gzip -9n $$root/usr/share/man/man1/juist.1 $$root/usr/share/man/man8/juistd.8; \
	for s in firewall instances exit-node ingress serve relay resolv manual-install; do \
		install -D -m 0755 packaging/$$s.sh $$root/usr/lib/juist/$$s.sh; \
	done; \
	install -D -m 0644 packaging/polkit/juist.rules $$root/usr/share/polkit-1/rules.d/60-juist.rules; \
	for f in juist juist-relay juist-relay-443 juist-invite juist-ingress; do \
		install -D -m 0644 packaging/firewalld/$$f.xml $$root/usr/lib/firewalld/services/$$f.xml; \
	done; \
	install -D -m 0644 packaging/completions/juist.bash $$root/usr/share/bash-completion/completions/juist; \
	install -D -m 0644 packaging/completions/_juist $$root/usr/share/zsh/site-functions/_juist; \
	install -D -m 0644 packaging/completions/juist.fish $$root/usr/share/fish/vendor_completions.d/juist.fish

# `make release` writes a release into build/release under stable names, so
# that releases/latest/download/NAME is always the newest, with SHA256SUMS
# signed by RELEASE_KEY as packaging/release-signers names and by
# RELEASE_SLHDSA_KEY as packaging/release-slhdsa.pem does. It builds the .debs
# and FreeBSD packages itself; the RPM (make rpm on Fedora) and the APKs (make
# android) must be built first.
RELEASE_DIR   ?= $(BUILDDIR)/release
RELEASE_KEY   ?= $(HOME)/.local/share/juist-signing/release-signing.key
RELEASE_SLHDSA_KEY ?= $(HOME)/.local/share/juist-signing/release-slhdsa.key
SLHDSA_PEM    ?= packaging/release-slhdsa.pem
RELEASE_RPM   ?= $(wildcard $(RPMTOP)/RPMS/x86_64/juist-*.x86_64.rpm)
RELEASE_APKS  ?= android/app/build/outputs/apk/release
APKSIGNER     ?= $(lastword $(sort $(wildcard $(ANDROID_HOME)/build-tools/*/apksigner)))
# An APK signed by another key than this certificate's, a test key say, is no release.
ANDROID_CERT  := $(shell cat packaging/android-release.sha256)

# make macos builds the tarball install.sh installs on a Mac: juist, juistd,
# their LaunchDaemon and setup.sh, the same bytes on any builder.
MACOS_ARCH ?= arm64

.PHONY: macos
macos: ## Build the macOS tarball for MACOS_ARCH (arm64, amd64) into build/macos
	@set -e; kit=$(BUILDDIR)/macos/$(MACOS_ARCH)/juist; \
	rm -rf $(BUILDDIR)/macos/$(MACOS_ARCH) && mkdir -p $$kit; \
	for c in $(CMDS); do \
		echo "==> $$c (darwin/$(MACOS_ARCH))"; \
		GOOS=darwin GOARCH=$(MACOS_ARCH) $(GOBUILD) -o $$kit/$$c ./cmd/$$c; \
	done; \
	install -m 0755 packaging/macos/setup.sh packaging/macos/juistd-launch $$kit/; \
	install -m 0644 packaging/macos/io.nning.juist.juistd.plist README.md LICENSE THIRD_PARTY_LICENSES $$kit/; \
	t=$$(git log -1 --format=%ct); \
	tar --sort=name --mtime=@$$t --owner=0 --group=0 --numeric-owner --mode=go-w \
		-C $(BUILDDIR)/macos/$(MACOS_ARCH) -cf - juist | gzip -n9 > $(BUILDDIR)/macos/juist-macos-$(MACOS_ARCH).tar.gz

.PHONY: release-files
release-files: ## Build the release's files under stable names into build/release, unsigned: the debs, FreeBSD's, the macOS tarballs, install.sh and, with RELEASE_RPM, the RPM
	@test "$(RPM_RELEASE)" = 1 || { echo "release: HEAD is no release tag vX.Y.Z, or the tree has changes"; exit 1; }
	@test -z "$(RELEASE_RPM)" || test "$(words $(RELEASE_RPM))" = 1 || { \
		echo "release: want one RPM in $(RPMTOP)/RPMS/x86_64, found $(words $(RELEASE_RPM)); or RELEASE_RPM=FILE"; exit 1; }
	@case "$(notdir $(RELEASE_RPM))" in ""|juist-$(RPM_VERSION)-1.*) ;; *) \
		echo "release: $(notdir $(RELEASE_RPM)) is no $(RPM_VERSION)-1; build it in a clone with the tag, not an archive"; exit 1;; esac
	@rm -rf $(RELEASE_DIR) && mkdir -p $(RELEASE_DIR)
	@set -e; for a in amd64 arm64; do \
		$(MAKE) --no-print-directory deb DEB_ARCH=$$a >/dev/null; \
		cp $(DEBTOP)/juist_*_$$a.deb $(RELEASE_DIR)/juist_$$a.deb; \
	done; \
	for a in amd64 aarch64; do \
		$(MAKE) --no-print-directory pkg-freebsd FREEBSD_ABI=FreeBSD:15:$$a >/dev/null; \
		cp $(BUILDDIR)/freebsd/juist-*.pkg $(RELEASE_DIR)/juist-freebsd15-$$a.pkg; \
	done; \
	for a in arm64 amd64; do \
		$(MAKE) --no-print-directory macos MACOS_ARCH=$$a >/dev/null; \
		cp $(BUILDDIR)/macos/juist-macos-$$a.tar.gz $(RELEASE_DIR)/; \
	done; \
	[ -z "$(RELEASE_RPM)" ] || cp $(RELEASE_RPM) $(RELEASE_DIR)/juist.x86_64.rpm; \
	cp packaging/install.sh $(RELEASE_DIR)/install.sh

.PHONY: release
release: ## Build a signed release into build/release: packages under stable names, SHA256SUMS and its two signatures
	@test -f $(RELEASE_KEY) || { echo "release: no signing key at $(RELEASE_KEY)"; exit 1; }
	@test -f $(RELEASE_SLHDSA_KEY) || { echo "release: no signing key at $(RELEASE_SLHDSA_KEY)"; exit 1; }
	@test -n "$(RELEASE_RPM)" || { echo "release: no RPM in $(RPMTOP)/RPMS/x86_64; make rpm on Fedora, or RELEASE_RPM=FILE"; exit 1; }
	@test -x "$(APKSIGNER)" || { echo "release: apksigner not found under ANDROID_HOME; or APKSIGNER=PATH"; exit 1; }
	@set -e; for abi in arm64-v8a x86_64; do \
		apk=$(RELEASE_APKS)/app-$$abi-release.apk; \
		test -f $$apk || { echo "release: $$apk missing; make android"; exit 1; }; \
		certs=$$($(APKSIGNER) verify --print-certs $$apk) || { echo "release: apksigner cannot verify $$apk"; exit 1; }; \
		echo "$$certs" | grep -q "SHA-256 digest: $(ANDROID_CERT)$$" || { \
			echo "release: $$apk is not signed by the release key (packaging/android-release.sha256)"; exit 1; }; \
	done
	@$(MAKE) --no-print-directory release-files
	@cp $(RELEASE_APKS)/app-arm64-v8a-release.apk $(RELEASE_DIR)/juist-android-arm64.apk
	@cp $(RELEASE_APKS)/app-x86_64-release.apk $(RELEASE_DIR)/juist-android-x86_64.apk
	@$(MAKE) --no-print-directory release-sign

.PHONY: release-sign
release-sign:
	cd $(RELEASE_DIR) && sha256sum -- * > SHA256SUMS
	ssh-keygen -Y sign -q -f $(RELEASE_KEY) -n juist-release $(RELEASE_DIR)/SHA256SUMS
	$(GO) run -C tools ./releasesig sign $(abspath $(RELEASE_SLHDSA_KEY)) $(abspath $(RELEASE_DIR))/SHA256SUMS
	@$(MAKE) --no-print-directory release-verify

# make release-ci takes the release that .github/workflows/release.yml drafts
# from the tag; the release key's store, alias and password file are Gradle's.
RELEASE_REPO  ?= nning/juist
RELEASE_CI    ?= $(BUILDDIR)/release-ci
GRADLE_PROPS  ?= $(HOME)/.gradle/gradle.properties
SIGNING_STORE ?= $(shell sed -n 's/^juist.signing.store=//p' $(GRADLE_PROPS) 2>/dev/null)
SIGNING_ALIAS ?= $(shell sed -n 's/^juist.signing.keyAlias=//p' $(GRADLE_PROPS) 2>/dev/null)
SIGNING_PASS  ?= $(shell sed -n 's/^juist.signing.passwordFile=//p' $(GRADLE_PROPS) 2>/dev/null)
ZIPALIGN      ?= $(lastword $(sort $(wildcard $(ANDROID_HOME)/build-tools/*/zipalign)))

.PHONY: release-ci
release-ci: ## Publish the release CI drafted for this tag: its packages checked against a build here and its APKs signed (NOTES=FILE)
	@test "$(RPM_RELEASE)" = 1 || { echo "release-ci: HEAD is no release tag vX.Y.Z, or the tree has changes"; exit 1; }
	@test -f "$(NOTES)" || { echo "release-ci: NOTES=FILE names the release notes"; exit 1; }
	@test -f $(RELEASE_KEY) || { echo "release-ci: no signing key at $(RELEASE_KEY)"; exit 1; }
	@test -f $(RELEASE_SLHDSA_KEY) || { echo "release-ci: no signing key at $(RELEASE_SLHDSA_KEY)"; exit 1; }
	@test -x "$(APKSIGNER)" -a -x "$(ZIPALIGN)" || { echo "release-ci: apksigner or zipalign not found under ANDROID_HOME"; exit 1; }
	@test -f "$(SIGNING_STORE)" -a -n "$(SIGNING_ALIAS)" -a -f "$(SIGNING_PASS)" || { \
		echo "release-ci: juist.signing.store, keyAlias and passwordFile in $(GRADLE_PROPS) name the release key"; exit 1; }
	@set -e; tag=v$(RPM_VERSION); ci=$(RELEASE_CI); \
	rm -rf $$ci && mkdir -p $$ci; \
	gh release download $$tag -R $(RELEASE_REPO) -D $$ci; \
	for f in $$ci/*; do \
		gh attestation verify $$f -R $(RELEASE_REPO) >/dev/null || { echo "release-ci: $${f##*/} has no provenance from $(RELEASE_REPO)"; exit 1; }; \
	done; \
	$(MAKE) --no-print-directory release-files RELEASE_RPM= >/dev/null; \
	for f in juist_amd64.deb juist_arm64.deb juist-freebsd15-amd64.pkg juist-freebsd15-aarch64.pkg \
		juist-macos-arm64.tar.gz juist-macos-amd64.tar.gz install.sh; do \
		cmp -s $$ci/$$f $(RELEASE_DIR)/$$f || { echo "release-ci: CI's $$f differs from the one built here"; exit 1; }; \
	done; \
	if command -v $(RPMBUILD) >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory rpm >/dev/null; \
		cmp -s $$ci/juist.x86_64.rpm $(RPMTOP)/RPMS/x86_64/juist-$(RPM_VERSION)-1.*.rpm || { echo "release-ci: CI's RPM differs from the one built here"; exit 1; }; \
	fi; \
	cp $$ci/juist.x86_64.rpm $(RELEASE_DIR)/; \
	for abi in arm64 x86_64; do \
		$(ZIPALIGN) -P 16 -f 4 $$ci/juist-android-$$abi-unsigned.apk $$ci/aligned.apk; \
		$(APKSIGNER) sign --ks $(SIGNING_STORE) --ks-key-alias $(SIGNING_ALIAS) --ks-pass file:$(SIGNING_PASS) \
			--out $(RELEASE_DIR)/juist-android-$$abi.apk $$ci/aligned.apk; \
		rm -f $$ci/aligned.apk $(RELEASE_DIR)/juist-android-$$abi.apk.idsig; \
		$(APKSIGNER) verify --print-certs $(RELEASE_DIR)/juist-android-$$abi.apk | grep -q "SHA-256 digest: $(ANDROID_CERT)$$" || { \
			echo "release-ci: juist-android-$$abi.apk is not signed by the release key"; exit 1; }; \
	done
	@$(MAKE) --no-print-directory release-sign
	@set -e; tag=v$(RPM_VERSION); \
	gh release upload $$tag -R $(RELEASE_REPO) --clobber $(RELEASE_DIR)/juist-android-*.apk $(RELEASE_DIR)/SHA256SUMS $(RELEASE_DIR)/SHA256SUMS.sig $(RELEASE_DIR)/SHA256SUMS.slhdsa; \
	for abi in arm64 x86_64; do gh release delete-asset $$tag juist-android-$$abi-unsigned.apk -R $(RELEASE_REPO) -y; done; \
	gh release edit $$tag -R $(RELEASE_REPO) --draft=false --latest --notes-file $(NOTES); \
	echo "release-ci: published $$tag"

.PHONY: release-verify
release-verify: ## Check build/release against SHA256SUMS and SHA256SUMS against its two signatures
	@ssh-keygen -Y verify -f packaging/release-signers -I juist -n juist-release \
		-s $(RELEASE_DIR)/SHA256SUMS.sig < $(RELEASE_DIR)/SHA256SUMS
	@perl packaging/slhdsa-verify $(SLHDSA_PEM) $(RELEASE_DIR)/SHA256SUMS.slhdsa $(RELEASE_DIR)/SHA256SUMS
	@cd $(RELEASE_DIR) && sha256sum --quiet -c SHA256SUMS
	@ls $(RELEASE_DIR)

# `make pkg-freebsd` is the FreeBSD package, written by packaging/freebsd/mkpkg
# rather than pkg-create(8), so that any system builds it, to the same bytes
# from one commit. FREEBSD_ABI picks the release and machine it installs on.
FREEBSD_ABI     ?= FreeBSD:15:amd64
FREEBSD_VERSION ?= $(call version,freebsd)

.PHONY: pkg-freebsd
pkg-freebsd: ## Build the FreeBSD package into build/freebsd
	@rm -rf $(BUILDDIR)/freebsd
	@sh packaging/freebsd/pkg.sh "$(GO)" "$(abspath $(BUILDDIR))/freebsd/juist-$(FREEBSD_VERSION).pkg" \
		"$(FREEBSD_VERSION)" "$(FREEBSD_ABI)" "$(abspath $(BUILDDIR))"

# `make image` is the service member's container image, written by
# packaging/image/mkimage as docker save would, for docker or podman load:
# juistd and juist for IMAGE_ARCH and this host's CA certificates.
IMAGE_ARCH    ?= amd64
IMAGE_VERSION ?= $(call version,image)
# The host's CA bundle: Debian's, Fedora's, or FreeBSD's.
IMAGE_CERTS ?= $(firstword $(wildcard /etc/ssl/certs/ca-certificates.crt \
	/etc/pki/ca-trust/extracted/pem/tls-ca-bundle.pem /etc/ssl/cert.pem))

.PHONY: image
image: ## Build the service member's container image into build/image
	@mkdir -p $(BUILDDIR)/image && rm -f $(BUILDDIR)/image/juist-*-$(IMAGE_ARCH).tar
	@bin=$(call bindir,linux,$(IMAGE_ARCH)); for c in juist juistd; do \
		GOOS=linux GOARCH=$(IMAGE_ARCH) $(GOBUILD) -o $$bin/$$c ./cmd/$$c || exit 1; \
	done
	@bin=$(call bindir,linux,$(IMAGE_ARCH)); $(GO) run ./packaging/image/mkimage -o $(BUILDDIR)/image/juist-$(IMAGE_VERSION)-$(IMAGE_ARCH).tar \
		-tag juist:$(IMAGE_VERSION) -arch $(IMAGE_ARCH) -mtime $$(git log -1 --format=%ct) -certs $(IMAGE_CERTS) \
		-license LICENSE -third-party THIRD_PARTY_LICENSES \
		-juistd $$bin/juistd -juist $$bin/juist
	@echo $(BUILDDIR)/image/juist-$(IMAGE_VERSION)-$(IMAGE_ARCH).tar

# `make install` builds the package this system's package manager takes and
# installs it: the .deb with apt, the RPM with dnf, FreeBSD's with pkg, with
# sudo unless make already runs as root. An upgrade keeps the state directory.
SUDO ?= sudo

.PHONY: install
install: ## Build this system's package (.deb, RPM or FreeBSD's) and install it with sudo; elsewhere on systemd, its files
	@set -e; \
	sudo=$(SUDO); [ "$$(id -u)" -eq 0 ] && sudo=; \
	if command -v apt >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory deb; \
		pkg=$$(find $(DEBTOP) -maxdepth 1 -name '*.deb'); \
		echo "==> installing $$pkg"; \
		$$sudo apt install -y "$$pkg"; \
	elif command -v dnf >/dev/null 2>&1; then \
		$(MAKE) --no-print-directory rpm; \
		pkg=$$(find $(RPMTOP)/RPMS -name '*.rpm'); \
		echo "==> installing $$pkg"; \
		$$sudo dnf install -y "$$pkg"; \
	elif [ "$$(uname)" = FreeBSD ]; then \
		abi=$$(pkg config abi); \
		$(MAKE) --no-print-directory pkg-freebsd FREEBSD_ABI=$$abi; \
		pkg=$$(find $(BUILDDIR)/freebsd -name '*.pkg'); \
		echo "==> installing $$pkg"; \
		$$sudo pkg add "$$pkg"; \
	elif [ -d /run/systemd/system ]; then \
		$(MAKE) --no-print-directory stage-systemd; \
		echo "==> installing $(SYSTEMDTOP)/root"; \
		$$sudo sh packaging/manual-install.sh install $(SYSTEMDTOP)/root; \
	else \
		echo "make install knows apt (Debian, Ubuntu), dnf (Fedora), pkg (FreeBSD) and systemd; use make deb, rpm or pkg-freebsd"; \
		exit 1; \
	fi

.PHONY: uninstall
uninstall: ## Remove what make install installed where no package manager serves
	@sudo=$(SUDO); [ "$$(id -u)" -eq 0 ] && sudo=; \
	$$sudo sh /usr/lib/juist/manual-install.sh uninstall

## --- lint ----------------------------------------------------------------

.PHONY: fmt
fmt: ## Format the source tree
	gofmt -w -l $(GO_PKG_DIRS)

.PHONY: fmt-check
fmt-check: ## Fail if any file is unformatted
	@unformatted=$$(gofmt -l $(GO_PKG_DIRS)); \
	if [ -n "$$unformatted" ]; then \
		echo "not gofmt'd:"; echo "$$unformatted"; \
		echo "run: make fmt"; \
		exit 1; \
	fi

.PHONY: vet
vet: ## Run go vet
	$(GO) vet $(GOFLAGS) ./...
	$(GO) vet $(GOFLAGS) -tags interop ./interop

.PHONY: staticcheck
staticcheck: ## Run staticcheck
	$(GO) build -C tools -o $(abspath $(BUILDDIR))/staticcheck honnef.co/go/tools/cmd/staticcheck
	$(BUILDDIR)/staticcheck ./...

.PHONY: govulncheck
govulncheck: ## Check dependencies against the Go vulnerability database
	$(GO) build -C tools -o $(abspath $(BUILDDIR))/govulncheck golang.org/x/vuln/cmd/govulncheck
	$(BUILDDIR)/govulncheck ./...

.PHONY: actionlint
actionlint: ## Lint the GitHub Actions workflows
	$(GO) build -C tools -o $(abspath $(BUILDDIR))/actionlint github.com/rhysd/actionlint/cmd/actionlint
	$(BUILDDIR)/actionlint

.PHONY: lint
lint: fmt-check vet staticcheck actionlint ## Run all static analysis

## --- modules -------------------------------------------------------------

.PHONY: tidy
tidy: ## Tidy go.mod / go.sum
	$(GO) mod tidy

.PHONY: licenses
licenses: ## Write THIRD_PARTY_LICENSES from the modules juist links
	$(GO) run ./packaging/licenses > THIRD_PARTY_LICENSES.tmp && mv THIRD_PARTY_LICENSES.tmp THIRD_PARTY_LICENSES

.PHONY: tidy-check
tidy-check: ## Fail if go.mod / go.sum are untidy (does not modify them)
	@cp go.mod go.mod.check.bak; cp go.sum go.sum.check.bak; \
	trap 'mv -f go.mod.check.bak go.mod; mv -f go.sum.check.bak go.sum' EXIT; \
	$(GO) mod tidy || exit 1; \
	if ! cmp -s go.mod go.mod.check.bak || ! cmp -s go.sum go.sum.check.bak; then \
		echo "go.mod/go.sum are not tidy; run: make tidy"; \
		exit 1; \
	fi

## --- aggregate -----------------------------------------------------------

# What make check runs, in order; make ci-vm makes each a step of its own.
CHECK_STEPS = fmt-check vet staticcheck actionlint tidy-check build-test test-race tcb repro

# A pass is stamped with the tree's hash, unless the tree changed meanwhile,
# a variable came from the command line or the environment rather than this
# file, or make ran with -n, -t, -q, -i or -e: make ci-vm FAST=1 takes make
# check from it. The stamp is written by a line of its own, which -n does
# not run, from the tree this run hashed, which no other run shares.
CHECK_AS_IS = $(if $(MAKEOVERRIDES)$(filter-out file,$(foreach v,$(CHECK_VARS),$(origin $(v))))$(strip \
	$(foreach f,i e,$(findstring $(f),$(MAKE_LETTERS))))$(MAKE_DRY),,yes)
CHECK_VARS  = CHECK_STEPS TEST_FLAGS GO GOFLAGS GOTOOLCHAIN CGO_ENABLED CMDS TCB_BUDGET
CHECK_TREE := $(BUILDDIR)/check.tree.$(shell echo $$PPID)

.PHONY: check
check: ## Everything CI gates on; run before pushing
	@rm -f $(BUILDDIR)/check.stamp $(CHECK_TREE); mkdir -p $(BUILDDIR); \
	find $(BUILDDIR) -maxdepth 1 -name 'check.tree.*' -mmin +1440 -delete; \
	if [ -n "$(CHECK_AS_IS)" ]; then sh ci/tree.sh > $(CHECK_TREE) 2>/dev/null || rm -f $(CHECK_TREE); fi
	@$(MAKE) --no-print-directory $(CHECK_STEPS)
	@if [ -s $(CHECK_TREE) ] && [ "$$(sh ci/tree.sh 2>/dev/null)" = "$$(cat $(CHECK_TREE))" ]; then \
		mv $(CHECK_TREE) $(BUILDDIR)/check.stamp; else rm -f $(CHECK_TREE); fi

.PHONY: print-%
print-%:
	@echo $($*)

# `make ci` is every job .github/workflows/ci.yml runs, on this machine: what
# check gates, with the host-feature probes failing rather than skipping as on
# the runner, then the cross builds, the vulnerability scan, the packages,
# and last the privileged tests, the one step that asks for sudo.
CI_TOOLS = ip ping iptables nft rpmbuild dpkg-deb sudo

.PHONY: ci
ci: ci-deps ## Run every CI job locally (asks for sudo for the privileged tests)
	JUIST_REQUIRE_HOST_NET=1 $(MAKE) --no-print-directory check
	$(MAKE) --no-print-directory cross govulncheck rpm deb pkg-freebsd
	$(MAKE) --no-print-directory test-os-plumbing-sudo
	@echo "ci: every job passed"

# `make ci-vm` is CI without a hosted runner, in stages, from a snapshot of
# the working tree: what only a VM shows, make check, the lab and the builds
# in a Fedora VM under KVM, which ci/main.go sets up in ~/.cache/juist-ci on
# first use, the lab beside it on this host. It logs to build/ci. STAGES
# runs some alone, FROM those from one on, FAST=1 takes make check from this
# host's stamp, LAB=vm nests the lab, CI_MAKE makes targets in the VM alone.
# The runner is run by exec, so that a signal to make reaches it, which go
# run would pass on to none.
.PHONY: ci-vm
ci-vm: ## Run CI in stages, in a KVM VM it sets up itself and the lab here (needs qemu, ssh); logs to build/ci
	@mkdir -p $(BUILDDIR)
	$(GO) build -o $(BUILDDIR)/ci-runner ./ci
	exec $(BUILDDIR)/ci-runner $(if $(CI_MAKE),-make "$(CI_MAKE)") $(if $(STAGES),-stages $(STAGES)) $(if $(FROM),-from $(FROM)) \
		$(if $(FAST),-fast) $(if $(LAB),-lab $(LAB))

.PHONY: ci-deps
ci-deps: ## Check the tools make ci needs, and say how to install them
	@missing=""; \
	for t in $(CI_TOOLS); do command -v $$t >/dev/null 2>&1 || missing="$$missing $$t"; done; \
	[ -c /dev/net/tun ] || missing="$$missing /dev/net/tun"; \
	if [ -n "$$missing" ]; then \
		echo "ci: missing:$$missing"; \
		echo "hint: on Fedora: sudo dnf install iproute iputils iptables-nft rpm-build systemd-rpm-macros dpkg"; \
		exit 1; \
	fi

.PHONY: clean
clean: ## Remove build and test artifacts
	rm -rf $(BUILDDIR)
	rm -f $(COVERPROFILE)
	$(GO) clean -testcache

# The private repository alone has it: publishing milestones to the public one.
-include private/publish.mk
