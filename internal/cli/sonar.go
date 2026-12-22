package cli

import (
	"bufio"
	"context"
	"fmt"
	"strings"

	"github.com/sunil-saini/isec/internal/execx"
	"github.com/sunil-saini/isec/internal/sonar"
)

const sonarUsage = "usage: isec sonar up|down|status|open|purge"

func sonarCmd(ctx context.Context, args []string, c streams) int {
	if len(args) == 0 {
		fmt.Fprintln(c.err, sonarUsage)
		return 2
	}
	var err error
	switch args[0] {
	case "up":
		if _, err = sonar.Up(ctx, c.err); err == nil {
			fmt.Fprintf(c.out, "SonarQube up at %s (admin password in %s)\n", sonar.URL(), sonar.PasswordFile())
		}
	case "down":
		err = sonar.Down(ctx)
	case "status":
		fmt.Fprintln(c.out, sonar.Status(ctx))
	case "open":
		_, err = execx.Run(ctx, "", "open", sonar.URL())
	case "purge":
		if !confirm(c, "Delete the local SonarQube containers, volumes and every analysis? [y/N] ") {
			return 1
		}
		err = sonar.Purge(ctx)
	default:
		fmt.Fprintln(c.err, sonarUsage)
		return 2
	}
	if err != nil {
		fmt.Fprintln(c.err, "isec sonar:", err)
		return 1
	}
	return 0
}

func confirm(c streams, prompt string) bool {
	fmt.Fprint(c.out, prompt)
	ans, _ := bufio.NewReader(c.in).ReadString('\n')
	return strings.TrimSpace(strings.ToLower(ans)) == "y"
}
