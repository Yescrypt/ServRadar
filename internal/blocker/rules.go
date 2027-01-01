package blocker

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"
)

// NFT is the program that changes the rules. Debian does not install it by
// itself, so switching blocking on checks that it is there.
const NFT = "/usr/sbin/nft"

const nftTimeout = 10 * time.Second

// A table that is made and deleted can be deleted even when it was not there.
const noTable = `table inet serverqalqon
delete table inet serverqalqon
`

// The chain comes after the kernel has recognized the connection (-200) and
// before Docker sends it on to a container (-100), so ports of containers are
// closed too. What is already open stays open: neither the session of the owner
// nor an answer of Telegram may be cut. Only on a server without any firewall the
// kernel does not follow connections while nobody is blocked, so the next block
// can cut an open session of the address that it blocks. The neighbour messages keep IPv6 alive
// if the router itself is in a blocked network.
const table = `table inet serverqalqon {
	set v4 {
		type ipv4_addr
		flags timeout
	}
	set v6 {
		type ipv6_addr
		flags timeout
	}
	chain block {
		type filter hook prerouting priority -150; policy accept;
		ct state established,related accept
		icmpv6 type { nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } accept
		ip saddr @v4 drop
		ip6 saddr & ffff:ffff:ffff:ffff:: @v6 drop
	}
}
`

// script replaces the whole table at once. Without blocks the table is still
// made and deleted again, which shows whether this kernel knows the rules.
func script(blocks map[string]time.Time, now time.Time) string {
	var text strings.Builder
	text.WriteString(noTable + table)
	count := 0
	for ip, until := range blocks {
		left := int(min(until.Sub(now), longest) / time.Second)
		if left < 1 {
			continue
		}
		set := "v4"
		if address, isV6 := strings.CutSuffix(ip, "/64"); isV6 {
			set, ip = "v6", address
		}
		fmt.Fprintf(&text, "add element inet serverqalqon %s { %s timeout %ds }\n", set, ip, left)
		count++
	}
	if count == 0 {
		text.WriteString("delete table inet serverqalqon\n")
	}
	return text.String()
}

// runNFT applies a script: all of it or nothing.
func runNFT(ctx context.Context, script string) error {
	ctx, cancel := context.WithTimeout(ctx, nftTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, NFT, "-f", "-")
	cmd.Env = []string{"LC_ALL=C"}
	cmd.Stdin = strings.NewReader(script)
	var problems bytes.Buffer
	cmd.Stdout, cmd.Stderr = &problems, &problems
	if err := cmd.Run(); err != nil {
		text := problems.String()
		return fmt.Errorf("nft: %w: %s", err, text[:min(len(text), 500)])
	}
	return nil
}

// Remove opens the server again for everybody, without any help of the blocker:
// that may be broken. Its service and socket must be stopped. Root calls it. all
// also deletes the list of addresses that are never blocked.
func Remove(ctx context.Context, all bool) error {
	const folder = "/var/lib/private/serverqalqon-blocker/"
	_, err := os.Lstat(folder + blocksFile)
	hadBlocks := err == nil
	if _, missing := os.Stat(NFT); missing == nil {
		err = runNFT(ctx, noTable)
	} else if err = nil; hadBlocks {
		err = fmt.Errorf("%s is missing, so the rules stay until they end", NFT)
	}
	// Only deleted, never written: the folder belongs to another user.
	if all {
		return errors.Join(err, os.RemoveAll(folder))
	}
	return errors.Join(err, os.RemoveAll(folder+blocksFile), os.RemoveAll(folder+blocksFile+".new"))
}
