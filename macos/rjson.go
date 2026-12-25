package main

import (
	"cmp"
	"slices"
	"strings"

	"github.com/passbolt/go-passbolt/api"
)

type royalObject struct {
	Type    string         `json:"Type"`
	Name    string         `json:"Name"`
	ID      string         `json:"ID"`
	URL     string         `json:"URL,omitempty"`
	Objects []*royalObject `json:"Objects,omitempty"`
}

type royalDocument struct {
	Objects []*royalObject `json:"Objects"`
}

// buildDocument повторяет дерево папок Passbolt. Записи из недоступных папок
// попадают в корень, папки без записей опускаются.
func buildDocument(entries []Entry, folders []api.Folder) royalDocument {
	known := make(map[string]bool, len(folders))
	for _, f := range folders {
		known[f.ID] = true
	}
	parent := func(id string) string {
		if known[id] {
			return id
		}
		return ""
	}

	creds := map[string][]Entry{}
	for _, e := range entries {
		p := parent(e.FolderID)
		creds[p] = append(creds[p], e)
	}
	children := map[string][]api.Folder{}
	for _, f := range folders {
		p := parent(f.FolderParentID)
		children[p] = append(children[p], f)
	}

	var build func(id string) []*royalObject
	build = func(id string) []*royalObject {
		out := []*royalObject{}
		for _, f := range children[id] {
			if objs := build(f.ID); len(objs) > 0 {
				out = append(out, &royalObject{Type: "Folder", Name: displayName(f.Name, f.ID), ID: f.ID, Objects: objs})
			}
		}
		sortByName(out)

		// Одноимённые записи одной папки иначе не различить в списке Royal.
		count := map[string]int{}
		for _, e := range creds[id] {
			count[e.Name]++
		}
		items := []*royalObject{}
		for _, e := range creds[id] {
			name := displayName(e.Name, e.ID)
			if count[e.Name] > 1 && e.Username != "" {
				name += " (" + e.Username + ")"
			}
			items = append(items, &royalObject{Type: "DynamicCredential", Name: name, ID: e.ID, URL: e.URI})
		}
		sortByName(items)
		return append(out, items...)
	}
	return royalDocument{Objects: build("")}
}

// displayName нужен потому, что Royal отклоняет весь документ, если у объекта нет имени.
func displayName(name, id string) string {
	if strings.TrimSpace(name) == "" {
		return "Без имени " + id[:min(8, len(id))]
	}
	return name
}

func sortByName(o []*royalObject) {
	slices.SortStableFunc(o, func(a, b *royalObject) int {
		return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.ID, b.ID))
	})
}
