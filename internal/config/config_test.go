package config

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestResolveLocationsUsesXDGAndFallbacks(t *testing.T) {
	home := t.TempDir()
	locations, err := ResolveLocations(Environment{HomeDir: home})
	if err != nil {
		t.Fatalf("ResolveLocations() error = %v", err)
	}
	if want := filepath.Join(home, ".config", "ctfkited", "config.toml"); locations.ConfigFile != want {
		t.Errorf("ConfigFile = %q, want %q", locations.ConfigFile, want)
	}

	configHome := filepath.Join(t.TempDir(), "config")
	locations, err = ResolveLocations(Environment{HomeDir: home, ConfigHome: configHome})
	if err != nil {
		t.Fatalf("ResolveLocations(XDG_CONFIG_HOME) error = %v", err)
	}
	if want := filepath.Join(configHome, "ctfkited", "config.toml"); locations.ConfigFile != want {
		t.Errorf("XDG ConfigFile = %q, want %q", locations.ConfigFile, want)
	}

	dataHome := filepath.Join(t.TempDir(), "data")
	cacheHome := filepath.Join(t.TempDir(), "cache")
	locations, err = ResolveLocations(Environment{
		HomeDir:   home,
		DataHome:  dataHome,
		CacheHome: cacheHome,
	})
	if err != nil {
		t.Fatalf("ResolveLocations(XDG data/cache) error = %v", err)
	}
	if want := filepath.Join(dataHome, "ctfkited"); locations.DataDir != want {
		t.Errorf("XDG DataDir = %q, want %q", locations.DataDir, want)
	}
	if want := filepath.Join(cacheHome, "ctfkited"); locations.CacheDir != want {
		t.Errorf("XDG CacheDir = %q, want %q", locations.CacheDir, want)
	}
}

func TestResolveLocationsRejectsRelativeXDGPath(t *testing.T) {
	_, err := ResolveLocations(Environment{HomeDir: t.TempDir(), ConfigHome: "relative"})
	if err == nil || !strings.Contains(err.Error(), "XDG_CONFIG_HOME") {
		t.Fatalf("ResolveLocations() error = %v, want XDG_CONFIG_HOME error", err)
	}
}

func TestLoadLayersDefaultsUserExplicitAndOverrides(t *testing.T) {
	home := t.TempDir()
	configHome := filepath.Join(home, "config")
	userPath := filepath.Join(configHome, "ctfkited", "config.toml")
	writeConfig(t, userPath, "[ui]\nrefresh_ms = 500\n")
	explicitPath := filepath.Join(home, "explicit.toml")
	writeConfig(t, explicitPath, "[ui]\nrefresh_ms = 600\nmax_recent_findings = 75\n")
	override := int64(700)

	config, _, err := Load(LoadInput{
		Environment:  Environment{HomeDir: home, ConfigHome: configHome},
		ExplicitPath: explicitPath,
		Overrides:    Overrides{UIRefreshMS: &override},
	})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if config.UI.RefreshMS != 700 {
		t.Errorf("RefreshMS = %d, want 700", config.UI.RefreshMS)
	}
	if config.UI.MaxRecentFindings != 75 {
		t.Errorf("MaxRecentFindings = %d, want 75", config.UI.MaxRecentFindings)
	}
	if config.Database.BusyTimeoutMS != Defaults().Database.BusyTimeoutMS {
		t.Errorf("BusyTimeoutMS = %d, want default", config.Database.BusyTimeoutMS)
	}
}

func TestLoadAllowsMissingUserConfigButRejectsMissingExplicitConfig(t *testing.T) {
	home := t.TempDir()
	configHome := filepath.Join(home, "config")
	dataHome := filepath.Join(home, "data")
	cacheHome := filepath.Join(home, "cache")
	_, _, err := Load(LoadInput{Environment: Environment{
		HomeDir:    home,
		ConfigHome: configHome,
		DataHome:   dataHome,
		CacheHome:  cacheHome,
	}})
	if err != nil {
		t.Fatalf("Load() error = %v, want missing user configuration allowed", err)
	}
	for _, path := range []string{configHome, dataHome, cacheHome} {
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("Load() created %q, stat error = %v", path, err)
		}
	}
	_, _, err = Load(LoadInput{
		Environment:  Environment{HomeDir: home},
		ExplicitPath: filepath.Join(home, "missing.toml"),
	})
	if err == nil {
		t.Fatal("Load(explicit missing file) error = nil, want error")
	}
}

func TestLoadRejectsNonRegularExplicitConfigPath(t *testing.T) {
	home := t.TempDir()
	directory := filepath.Join(home, "configuration-directory")
	if err := os.Mkdir(directory, 0o700); err != nil {
		t.Fatalf("Mkdir(%q) error = %v", directory, err)
	}

	_, _, err := Load(LoadInput{
		Environment:  Environment{HomeDir: home},
		ExplicitPath: directory,
	})
	if err == nil || !strings.Contains(err.Error(), "not a regular file") {
		t.Fatalf("Load(nonregular explicit path) error = %v, want regular-file error", err)
	}
}

func TestLoadRejectsUnknownKeysInvalidPatternsAndHardLimitOverflow(t *testing.T) {
	home := t.TempDir()
	for name, contents := range map[string]string{
		"malformed": "[ui\nrefresh_ms = 250\n",
		"duplicate": "[ui]\nrefresh_ms = 250\nrefresh_ms = 500\n",
		"unknown":   "unknown = true\n",
		"pattern":   "[flags]\npatterns = ['[']\n",
		"limit":     "[limits]\nconcurrency = 33\n",
		"schema":    "schema_version = 2\n",
		"positive":  "[database]\nbusy_timeout_ms = 0\n",
		"enum":      "[sandbox]\nprovider = 'unsupported'\n",
	} {
		t.Run(name, func(t *testing.T) {
			path := filepath.Join(home, name+".toml")
			writeConfig(t, path, contents)
			_, _, err := Load(LoadInput{Environment: Environment{HomeDir: home}, ExplicitPath: path})
			if err == nil {
				t.Fatal("Load() error = nil, want validation error")
			}
		})
	}
}

func TestLoadAppliesIndividualLimitOverride(t *testing.T) {
	home := t.TempDir()
	concurrency := int64(7)
	config, _, err := Load(LoadInput{
		Environment: Environment{HomeDir: home},
		Overrides: Overrides{
			Limits: &LimitOverrides{Concurrency: &concurrency},
		},
	})
	if err != nil {
		t.Fatalf("Load() error = %v", err)
	}
	if config.Limits.Concurrency != concurrency {
		t.Errorf("Concurrency = %d, want %d", config.Limits.Concurrency, concurrency)
	}
	if config.Limits.MaxRequests != Defaults().Limits.MaxRequests {
		t.Errorf("MaxRequests = %d, want preserved default %d", config.Limits.MaxRequests, Defaults().Limits.MaxRequests)
	}
}

func TestRedactedHashIsDeterministic(t *testing.T) {
	config := Defaults()
	first, err := config.RedactedHash()
	if err != nil {
		t.Fatalf("RedactedHash() error = %v", err)
	}
	second, err := config.RedactedHash()
	if err != nil {
		t.Fatalf("RedactedHash() second error = %v", err)
	}
	if first != second {
		t.Errorf("RedactedHash() = %q then %q, want deterministic result", first, second)
	}
}

func writeConfig(t *testing.T, path, contents string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatalf("MkdirAll(%q) error = %v", path, err)
	}
	if err := os.WriteFile(path, []byte(contents), 0o600); err != nil {
		t.Fatalf("WriteFile(%q) error = %v", path, err)
	}
}
