package email

import (
	"bytes"
	"embed"
	"fmt"
	"html/template"
	"io/fs"
	"path"
	"time"
)

//go:embed templates/*.html
var embeddedTemplates embed.FS

type Renderer struct {
	templateMap map[string]*template.Template
}

func NewRenderer() (*Renderer, error) {
	entries, err := fs.Glob(embeddedTemplates, "templates/*.html")
	if err != nil {
		return nil, fmt.Errorf("failed to glob email templates: %w", err)
	}

	r := &Renderer{
		templateMap: make(map[string]*template.Template),
	}

	for _, file := range entries {
		name := path.Base(file)
		if name == "base.html" {
			continue
		}

		tmpl, err := template.ParseFS(embeddedTemplates, "templates/base.html", file)
		if err != nil {
			return nil, fmt.Errorf("failed to parse template %s: %w", name, err)
		}
		r.templateMap[name] = tmpl
	}

	return r, nil
}

func (r *Renderer) Render(templateName string, data any) (string, error) {
	tmpl, ok := r.templateMap[templateName]
	if !ok {
		return "", fmt.Errorf("template %s not found", templateName)
	}

	var buf bytes.Buffer
	if err := tmpl.ExecuteTemplate(&buf, templateName, enrichData(data)); err != nil {
		return "", fmt.Errorf("failed to render template %s: %w", templateName, err)
	}

	return buf.String(), nil
}

func enrichData(data any) any {
	if m, ok := data.(map[string]any); ok {
		if _, exists := m["Year"]; !exists {
			m["Year"] = time.Now().Year()
		}
		return m
	}
	return data
}
