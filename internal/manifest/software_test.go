package manifest

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// testdata/vpc-2026.12.06-1.json is that release's published manifest (the
// GitHub Release's asset): the first replica release with a software disk.
func TestSoftwareDisk(t *testing.T) {
	b, err := os.ReadFile("testdata/vpc-2026.12.06-1.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := Parse(b)
	if err != nil {
		t.Fatalf("published manifest refused: %v", err)
	}
	if p.Software == nil || p.Software.VerityRoot != "0cd5ebd65cf3d4989b55f4f397f30096ee115e4be93f9cf010e9b58cacc3c9cf" || p.Software.HashOffset != 23710687232 {
		t.Fatalf("software disk %+v", p.Software)
	}

	edit := func(f func(pred map[string]any)) []byte {
		var st map[string]any
		if err := json.Unmarshal(b, &st); err != nil {
			t.Fatal(err)
		}
		f(st["predicate"].(map[string]any))
		out, err := json.Marshal(st)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	sw := func(pred map[string]any) map[string]any { return pred["software_disk"].(map[string]any) }
	for name, f := range map[string]func(map[string]any){
		"short root":        func(p map[string]any) { sw(p)["verity_root_sha256"] = "0cd5eb" },
		"no hash offset":    func(p map[string]any) { sw(p)["verity_hash_offset"] = 0 },
		"base image by tag": func(p map[string]any) { sw(p)["base_image"] = "docker.io/vllm/vllm-openai:latest" },
		"unknown field":     func(p map[string]any) { sw(p)["extra"] = true },
	} {
		if _, err := Parse(edit(f)); err == nil {
			t.Errorf("%s: accepted", name)
		}
	}
	// A manifest from before the software disk still parses.
	if p, err := Parse(edit(func(p map[string]any) { delete(p, "software_disk") })); err != nil || p.Software != nil {
		t.Errorf("manifest without a software disk: %v", err)
	}
	if !strings.Contains(p.Software.BaseImage, "@sha256:") {
		t.Errorf("base image %q", p.Software.BaseImage)
	}
}
