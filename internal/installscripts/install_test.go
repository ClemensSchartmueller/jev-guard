package installscripts_test

import (
	"strings"
	"testing"
)

var releaseBinary = []byte("jev-guard release binary v1")

func TestInstallVerifiesChecksumAndInstallsLatestRelease(t *testing.T) {
	t.Parallel()
	forEachInstaller(t, func(t *testing.T, in installer) {
		res := in.run(t, scenario{
			releases: goodRelease(in, defaultRepo, "latest", releaseBinary),
			existing: []byte("old binary"),
		})
		requireSuccess(t, res)
		requireInstalled(t, in, res, releaseBinary)
		requireStagedInInstallDir(t, res, binaryWrites(res, in.asset()))
		requireRequested(t, res,
			releaseURL(defaultRepo, "latest", "checksums.txt"),
			releaseURL(defaultRepo, "latest", in.asset()),
		)
	})
}

// requireRequested checks the installer downloaded exactly urls, in any order.
func requireRequested(t *testing.T, res result, urls ...string) {
	t.Helper()
	got := map[string]int{}
	for _, u := range requestedURLs(res) {
		got[u]++
	}
	want := map[string]int{}
	for _, u := range urls {
		want[u]++
	}
	if len(got) != len(want) {
		t.Fatalf("requested %q, want %q", requestedURLs(res), urls)
	}
	for u, n := range want {
		if got[u] != n {
			t.Fatalf("requested %q, want %q", requestedURLs(res), urls)
		}
	}
}

func TestInstallRefusesBinaryThatDoesNotMatchChecksum(t *testing.T) {
	t.Parallel()
	forEachInstaller(t, func(t *testing.T, in installer) {
		tampered := goodRelease(in, defaultRepo, "latest", releaseBinary)
		tampered[defaultRepo+"/releases/latest/download/"+in.asset()] = []byte("tampered binary")
		res := in.run(t, scenario{releases: tampered, existing: []byte("old binary")})
		requireFailure(t, res, "checksum mismatch")
		requireUntouched(t, res, []byte("old binary"))
	})
}

func TestInstallRefusesBinaryMissingFromChecksums(t *testing.T) {
	t.Parallel()
	cases := map[string]func(in installer) string{
		"no entry": func(in installer) string {
			return checksumLine("jev-guard-darwin-arm64", releaseBinary)
		},
		"entry for a similar name": func(in installer) string {
			return checksumLine(in.asset()+"-old", releaseBinary)
		},
		"duplicate entries": func(in installer) string {
			return checksumLine(in.asset(), releaseBinary) + checksumLine("*"+in.asset(), releaseBinary)
		},
		"extra field": func(in installer) string {
			return strings.TrimSuffix(checksumLine(in.asset(), releaseBinary), "\n") + " unexpected\n"
		},
		"malformed digest": func(in installer) string {
			return "not-a-sha256  " + in.asset() + "\n"
		},
	}
	for name, checksums := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachInstaller(t, func(t *testing.T, in installer) {
				res := in.run(t, scenario{
					releases: release(defaultRepo, "latest", in.asset(), releaseBinary, checksums(in)),
				})
				requireFailure(t, res, "checksums.txt has no single SHA-256 entry")
				requireUntouched(t, res, nil)
			})
		})
	}
}

func TestInstallAcceptsChecksumFormats(t *testing.T) {
	t.Parallel()
	cases := map[string]func(in installer) string{
		"CRLF": func(in installer) string {
			return strings.ReplaceAll(checksumLine(in.asset(), releaseBinary), "\n", "\r\n")
		},
		"uppercase hex": func(in installer) string {
			digest, rest, _ := strings.Cut(checksumLine(in.asset(), releaseBinary), " ")
			return strings.ToUpper(digest) + " " + rest
		},
		"binary marker": func(in installer) string {
			return strings.Replace(checksumLine("*"+in.asset(), releaseBinary), "  ", " ", 1)
		},
	}
	for name, checksums := range cases {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			forEachInstaller(t, func(t *testing.T, in installer) {
				res := in.run(t, scenario{
					releases: release(defaultRepo, "latest", in.asset(), releaseBinary, checksums(in)),
				})
				requireSuccess(t, res)
				requireInstalled(t, in, res, releaseBinary)
			})
		})
	}
}

func TestInstallFailsClosedWithoutSHA256Tool(t *testing.T) {
	t.Parallel()
	forEachInstaller(t, func(t *testing.T, in installer) {
		res := in.run(t, scenario{
			releases:   goodRelease(in, defaultRepo, "latest", releaseBinary),
			existing:   []byte("old binary"),
			noHashTool: true,
		})
		requireFailure(t, res, "No SHA-256 tool found")
		requireUntouched(t, res, []byte("old binary"))
	})
}

func TestInstallFailedDownloadKeepsExistingBinary(t *testing.T) {
	t.Parallel()
	forEachInstaller(t, func(t *testing.T, in installer) {
		res := in.run(t, scenario{
			releases:          goodRelease(in, defaultRepo, "latest", releaseBinary),
			existing:          []byte("old binary"),
			truncateDownloads: true,
		})
		requireFailure(t, res, "")
		requireUntouched(t, res, []byte("old binary"))
	})
}

func TestInstallDownloadsFromJevGuardRepo(t *testing.T) {
	t.Parallel()
	const fork = "some-user/jev-guard.fork_2"
	forEachInstaller(t, func(t *testing.T, in installer) {
		res := in.run(t, scenario{
			env: map[string]string{
				"JEV_GUARD_REPO":    fork,
				"GITHUB_REPOSITORY": "ci-owner/ci-repo",
			},
			releases: goodRelease(in, fork, "latest", releaseBinary),
		})
		requireSuccess(t, res)
		requireInstalled(t, in, res, releaseBinary)
		requireRequested(t, res,
			releaseURL(fork, "latest", "checksums.txt"),
			releaseURL(fork, "latest", in.asset()),
		)
	})
}

func TestInstallIgnoresGitHubRepository(t *testing.T) {
	t.Parallel()
	forEachInstaller(t, func(t *testing.T, in installer) {
		res := in.run(t, scenario{
			env:      map[string]string{"GITHUB_REPOSITORY": "ci-owner/ci-repo"},
			releases: goodRelease(in, defaultRepo, "latest", releaseBinary),
		})
		requireSuccess(t, res)
		requireRequested(t, res,
			releaseURL(defaultRepo, "latest", "checksums.txt"),
			releaseURL(defaultRepo, "latest", in.asset()),
		)
	})
}

func TestInstallRejectsInvalidJevGuardRepo(t *testing.T) {
	t.Parallel()
	for _, repo := range []string{
		"jev-guard",
		"owner/repo/extra",
		"owner/re po",
		"owner/repo\n",
		"https://evil.example.com/owner/repo",
		"./repo",
		"../repo",
		"owner/.",
		"owner/..",
	} {
		t.Run(repo, func(t *testing.T) {
			t.Parallel()
			forEachInstaller(t, func(t *testing.T, in installer) {
				res := in.run(t, scenario{
					env:      map[string]string{"JEV_GUARD_REPO": repo},
					releases: goodRelease(in, defaultRepo, "latest", releaseBinary),
				})
				requireFailure(t, res, "JEV_GUARD_REPO")
				requireRequested(t, res)
				requireUntouched(t, res, nil)
			})
		})
	}
}

func TestInstallPinnedJevGuardVersion(t *testing.T) {
	t.Parallel()
	forEachInstaller(t, func(t *testing.T, in installer) {
		res := in.run(t, scenario{
			env:      map[string]string{"JEV_GUARD_VERSION": "v0.6.0"},
			releases: goodRelease(in, defaultRepo, "v0.6.0", releaseBinary),
		})
		requireSuccess(t, res)
		requireInstalled(t, in, res, releaseBinary)
		requireRequested(t, res,
			releaseURL(defaultRepo, "v0.6.0", "checksums.txt"),
			releaseURL(defaultRepo, "v0.6.0", in.asset()),
		)
	})
}

func TestInstallPinnedPrereleaseVersion(t *testing.T) {
	t.Parallel()
	forEachInstaller(t, func(t *testing.T, in installer) {
		res := in.run(t, scenario{
			env:      map[string]string{"JEV_GUARD_VERSION": "v0.6.1-rc.1"},
			releases: goodRelease(in, defaultRepo, "v0.6.1-rc.1", releaseBinary),
		})
		requireSuccess(t, res)
		requireInstalled(t, in, res, releaseBinary)
	})
}

func TestInstallRejectsInvalidJevGuardVersion(t *testing.T) {
	t.Parallel()
	for _, version := range []string{"0.6.0", "v0.6.0/../../x", "LATEST"} {
		t.Run(version, func(t *testing.T) {
			t.Parallel()
			forEachInstaller(t, func(t *testing.T, in installer) {
				res := in.run(t, scenario{
					env:      map[string]string{"JEV_GUARD_VERSION": version},
					releases: goodRelease(in, defaultRepo, "latest", releaseBinary),
				})
				requireFailure(t, res, "JEV_GUARD_VERSION")
				requireRequested(t, res)
				requireUntouched(t, res, nil)
			})
		})
	}
}

func TestInstallBuildsFromSourceIntoStagingFile(t *testing.T) {
	t.Parallel()
	forEachInstaller(t, func(t *testing.T, in installer) {
		res := in.run(t, scenario{sourceTree: true, existing: []byte("old binary")})
		requireSuccess(t, res)
		requireInstalled(t, in, res, []byte("built-from-source"))
		requireStagedInInstallDir(t, res, res.builds)
		requireRequested(t, res)
	})
}
