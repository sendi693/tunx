package sap

import (
	"fmt"
	"net/http"
	"os"
	"os/exec"
	"regexp"
	"strings"
	"time"
)

// RegionEndpoint maps a SAP region code to its Cloud Foundry API endpoint and short slug.
type RegionEndpoint struct {
	API  string
	Slug string
}

// Regions holds all supported SAP BTP Cloud Foundry region mappings.
var Regions = map[string]RegionEndpoint{
	"SG":     {API: "https://api.cf.ap21.hana.ondemand.com", Slug: "sg"},
	"US":     {API: "https://api.cf.us10-001.hana.ondemand.com", Slug: "us"},
	"AU-A":   {API: "https://api.cf.ap10.hana.ondemand.com", Slug: "au-a"},
	"BR-A":   {API: "https://api.cf.br10.hana.ondemand.com", Slug: "br-a"},
	"KR-A":   {API: "https://api.cf.ap12.hana.ondemand.com", Slug: "kr-a"},
	"CA-A":   {API: "https://api.cf.ca10.hana.ondemand.com", Slug: "ca-a"},
	"US-V-A": {API: "https://api.cf.us10-001.hana.ondemand.com", Slug: "us-v-a"},
	"US-O-A": {API: "https://api.cf.us11.hana.ondemand.com", Slug: "us-o-a"},
	"DE-A":   {API: "https://api.cf.eu10-005.hana.ondemand.com", Slug: "de-a"},
	"JP-A":   {API: "https://api.cf.jp10.hana.ondemand.com", Slug: "jp-a"},
	"SG-A":   {API: "https://api.cf.ap11.hana.ondemand.com", Slug: "sg-a"},
	"AU-G":   {API: "https://api.cf.ap30.hana.ondemand.com", Slug: "au-g"},
	"BR-G":   {API: "https://api.cf.br30.hana.ondemand.com", Slug: "br-g"},
	"US-G":   {API: "https://api.cf.us30.hana.ondemand.com", Slug: "us-g"},
	"DE-G":   {API: "https://api.cf.eu30.hana.ondemand.com", Slug: "de-g"},
	"JP-O-G": {API: "https://api.cf.jp30.hana.ondemand.com", Slug: "jp-o-g"},
	"JP-T-G": {API: "https://api.cf.jp31.hana.ondemand.com", Slug: "jp-t-g"},
	"IL-G":   {API: "https://api.cf.il30.hana.ondemand.com", Slug: "il-g"},
	"IN-G":   {API: "https://api.cf.in30.hana.ondemand.com", Slug: "in-g"},
	"SA-G":   {API: "https://api.cf.sa31.hana.ondemand.com", Slug: "sa-g"},
	"AU-M":   {API: "https://api.cf.ap20.hana.ondemand.com", Slug: "au-m"},
	"BR-M":   {API: "https://api.cf.br20.hana.ondemand.com", Slug: "br-m"},
	"CA-M":   {API: "https://api.cf.ca20.hana.ondemand.com", Slug: "ca-m"},
	"US-V-M": {API: "https://api.cf.us21.hana.ondemand.com", Slug: "us-v-m"},
	"US-W-M": {API: "https://api.cf.us20.hana.ondemand.com", Slug: "us-w-m"},
	"NL-M":   {API: "https://api.cf.eu20-001.hana.ondemand.com", Slug: "nl-m"},
	"JP-M":   {API: "https://api.cf.jp20.hana.ondemand.com", Slug: "jp-m"},
	"SG-M":   {API: "https://api.cf.ap21.hana.ondemand.com", Slug: "sg-m"},
	"AE-N":   {API: "https://api.cf.neo-ae1.hana.ondemand.com", Slug: "ae-n"},
	"SA-N":   {API: "https://api.cf.neo-sa1.hana.ondemand.com", Slug: "sa-n"},
}

// Account represents a single SAP BTP deployment / keepalive target.
type Account struct {
	Email    string
	Password string
	Region   string
	UUID     string
	AppName  string
	VMPT     string
	AGN      string
	AGK      string
}

var invalidNameChars = regexp.MustCompile(`[^a-zA-Z0-9_-]`)

// LoadAccountsFromEnv parses space-separated multi-account SAP environment variables.
func LoadAccountsFromEnv() ([]Account, error) {
	emails := strings.Fields(os.Getenv("CF_USERNAMES"))
	passes := strings.Fields(os.Getenv("CF_PASSWORDS"))
	regions := strings.Fields(os.Getenv("REGIONS"))
	uuids := strings.Fields(os.Getenv("UUIDS"))

	if len(emails) == 0 || len(emails) != len(passes) || len(emails) != len(regions) || len(emails) != len(uuids) {
		return nil, fmt.Errorf("CF_USERNAMES, CF_PASSWORDS, REGIONS, UUIDS are required and must have equal counts")
	}

	appNames := strings.Fields(os.Getenv("APP_NAMES"))
	vmpts := strings.Fields(os.Getenv("VMPTS"))
	agns := strings.Fields(os.Getenv("AGNS"))
	agks := strings.Fields(os.Getenv("AGKS"))

	accounts := make([]Account, 0, len(emails))
	for i := range emails {
		reg := strings.ToUpper(regions[i])
		ep, ok := Regions[reg]
		if !ok {
			return nil, fmt.Errorf("unknown SAP region %q", reg)
		}
		appName := optAt(appNames, i)
		if appName == "" {
			appName = "sap-" + ep.Slug + "-" + invalidNameChars.ReplaceAllString(emails[i], "-")
		} else {
			appName = invalidNameChars.ReplaceAllString(appName, "-")
		}
		accounts = append(accounts, Account{
			Email:    emails[i],
			Password: passes[i],
			Region:   reg,
			UUID:     uuids[i],
			AppName:  appName,
			VMPT:     optAt(vmpts, i),
			AGN:      optAt(agns, i),
			AGK:      optAt(agks, i),
		})
	}
	return accounts, nil
}

// Run executes "deploy", "keepalive", or "delete" across all configured SAP accounts.
func Run(action string) error {
	if _, err := exec.LookPath("cf"); err != nil {
		return fmt.Errorf("Cloud Foundry CLI 'cf' is required in PATH")
	}
	accounts, err := LoadAccountsFromEnv()
	if err != nil {
		return err
	}
	dockerImage := os.Getenv("SAP_DOCKER_IMAGE")
	if action == "deploy" && dockerImage == "" {
		return fmt.Errorf("SAP_DOCKER_IMAGE must be set for deploy")
	}

	delApps := strings.Fields(os.Getenv("DELAPP"))

	for idx, acc := range accounts {
		ep := Regions[acc.Region]
		if err := cfLogin(ep.API, acc.Email, acc.Password); err != nil {
			fmt.Fprintf(os.Stderr, "[%d] login failed (%s): %v\n", idx+1, acc.Email, err)
			continue
		}

		if action == "delete" {
			for _, app := range delApps {
				_ = runCF("delete", app, "-r", "-f")
				fmt.Printf("[%d] deleted app %s\n", idx+1, app)
			}
			continue
		}

		route, _ := cfAppRoute(acc.AppName)
		if action == "keepalive" {
			if route == "" || !checkEndpointAlive("https://"+route+"/"+acc.UUID) {
				fmt.Printf("[%d] restarting %s (%s)\n", idx+1, acc.AppName, acc.Region)
				_ = runCF("restart", acc.AppName)
			} else {
				fmt.Printf("[%d] %s is healthy\n", idx+1, acc.AppName)
			}
			continue
		}

		// deploy
		if route != "" && checkEndpointAlive("https://"+route+"/"+acc.UUID) {
			fmt.Printf("[%d] %s already running at https://%s/%s\n", idx+1, acc.AppName, route, acc.UUID)
			continue
		}
		if err := runCF("push", acc.AppName, "--docker-image", dockerImage, "-m", "512M", "--health-check-type", "port", "--no-start"); err != nil {
			fmt.Fprintf(os.Stderr, "[%d] push failed for %s: %v\n", idx+1, acc.AppName, err)
			continue
		}
		_ = runCF("set-env", acc.AppName, "uuid", acc.UUID)
		if acc.VMPT != "" {
			_ = runCF("set-env", acc.AppName, "vmpt", acc.VMPT)
			_ = runCF("set-env", acc.AppName, "argo", "y")
			if acc.AGN != "" {
				_ = runCF("set-env", acc.AppName, "agn", acc.AGN)
			}
			if acc.AGK != "" {
				_ = runCF("set-env", acc.AppName, "agk", acc.AGK)
			}
		}
		if route, err = cfAppRoute(acc.AppName); err == nil && route != "" {
			_ = runCF("set-env", acc.AppName, "DOMAIN", route)
		}
		_ = runCF("start", acc.AppName)
		fmt.Printf("[%d] deployed %s (%s): https://%s/%s\n", idx+1, acc.AppName, acc.Region, route, acc.UUID)
	}
	return nil
}

func cfLogin(api, user, pass string) error {
	if err := runCF("login", "-a", api, "-u", user, "-p", pass); err != nil {
		return err
	}
	org, err := firstCFLine("orgs")
	if err != nil {
		return err
	}
	space, err := firstCFLine("spaces")
	if err != nil {
		return err
	}
	return runCF("target", "-o", org, "-s", space)
}

func firstCFLine(subcmd string) (string, error) {
	out, err := exec.Command("cf", subcmd).Output()
	if err != nil {
		return "", err
	}
	lines := strings.Split(strings.TrimSpace(string(out)), "\n")
	if len(lines) < 4 {
		return "", fmt.Errorf("no %s found", subcmd)
	}
	return strings.TrimSpace(lines[3]), nil
}

func cfAppRoute(app string) (string, error) {
	out, err := exec.Command("cf", "app", app).Output()
	if err != nil {
		return "", err
	}
	for _, line := range strings.Split(string(out), "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "routes:") {
			fields := strings.Fields(line)
			if len(fields) >= 2 {
				return fields[1], nil
			}
		}
	}
	return "", nil
}

func checkEndpointAlive(url string) bool {
	client := &http.Client{Timeout: 8 * time.Second}
	resp, err := client.Get(url)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	return resp.StatusCode >= 200 && resp.StatusCode < 400
}

func runCF(args ...string) error {
	cmd := exec.Command("cf", args...)
	cmd.Stdout = os.Stdout
	cmd.Stderr = os.Stderr
	return cmd.Run()
}

func optAt(slice []string, i int) string {
	if i >= len(slice) || slice[i] == "no" {
		return ""
	}
	return slice[i]
}
