package bitbucket

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"mime"
	"mime/multipart"
	"net/http"
	"net/textproto"
	"net/url"
	"path"
	"sort"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
	"gopkg.in/yaml.v3"
)

const (
	initialInventoryPath = "inventory.yaml"
	initialAccessPath    = "access/initial.yaml"
)

type bootstrapRepositoryResponse struct {
	UUID       string `json:"uuid"`
	Mainbranch *struct {
		Name string `json:"name"`
	} `json:"mainbranch"`
}

type bootstrapPermissionPage struct {
	Next   string `json:"next"`
	Values []struct {
		Permission string `json:"permission"`
		Repository struct {
			UUID string `json:"uuid"`
		} `json:"repository"`
	} `json:"values"`
}

type bootstrapInventory struct {
	Servers map[string]bootstrapServer `yaml:"servers"`
}

type bootstrapServer struct {
	ID     string              `yaml:"id"`
	Status domain.ServerStatus `yaml:"status"`
	Tags   []string            `yaml:"tags"`
}

func (c *HTTPClient) ValidateWriteAccess(ctx context.Context) error {
	if c == nil || c.client == nil {
		return errors.New("Bitbucket client is required")
	}

	repository, err := c.loadBootstrapRepository(ctx)
	if err != nil {
		return fmt.Errorf("validate Bitbucket repository: %w", err)
	}
	if strings.TrimSpace(repository.UUID) == "" {
		return errors.New("Bitbucket repository response has no UUID")
	}

	baseURL := strings.TrimRight(c.apiURL, "/") +
		"/user/workspaces/" + url.PathEscape(c.workspace) +
		"/permissions/repositories"

	parsed, err := url.Parse(baseURL)
	if err != nil {
		return fmt.Errorf("build Bitbucket permissions URL: %w", err)
	}
	query := parsed.Query()
	query.Set("q", `repository.uuid="`+repository.UUID+`"`)
	parsed.RawQuery = query.Encode()

	seen := make(map[string]struct{})
	for parsed != nil {
		pageURL := parsed.String()
		if _, exists := seen[pageURL]; exists {
			return errors.New("Bitbucket permissions pagination did not advance")
		}
		seen[pageURL] = struct{}{}

		request, err := c.newRequest(ctx, pageURL)
		if err != nil {
			return err
		}
		body, err := c.do(request)
		if err != nil {
			return fmt.Errorf("validate Bitbucket repository write access: %w", err)
		}

		var page bootstrapPermissionPage
		if err := json.Unmarshal(body, &page); err != nil {
			return fmt.Errorf("decode Bitbucket permissions response: %w", err)
		}
		if page.Values == nil {
			return errors.New("Bitbucket permissions response has no values")
		}

		for _, entry := range page.Values {
			if entry.Repository.UUID != repository.UUID {
				continue
			}
			switch strings.ToLower(entry.Permission) {
			case "write", "admin":
				return nil
			}
		}

		if page.Next == "" {
			break
		}

		next, err := url.Parse(page.Next)
		if err != nil {
			return fmt.Errorf("parse Bitbucket permissions pagination URL: %w", err)
		}
		apiBase, err := url.Parse(c.apiURL)
		if err != nil {
			return fmt.Errorf("parse Bitbucket API URL: %w", err)
		}
		expectedPrefix := "/2.0/user/workspaces/" +
			url.PathEscape(c.workspace) +
			"/permissions/repositories"
		if next.Scheme != "https" ||
			!strings.EqualFold(next.Host, apiBase.Host) ||
			next.User != nil ||
			next.Fragment != "" ||
			next.EscapedPath() != expectedPrefix {
			return errors.New("Bitbucket returned an invalid permissions pagination URL")
		}
		parsed = next
	}

	return errors.New("Bitbucket repository write permission is required")
}

func (c *HTTPClient) ValidateReadAccess(ctx context.Context) error {
	if c == nil || c.client == nil {
		return errors.New("Bitbucket client is required")
	}
	if _, err := c.latestCommitSHA(ctx); err != nil {
		return fmt.Errorf("validate Bitbucket repository read access: %w", err)
	}
	return nil
}

func (c *HTTPClient) FindRegisteredServerID(
	ctx context.Context,
	serverName string,
) (string, bool, error) {
	if strings.TrimSpace(serverName) == "" {
		return "", false, errors.New("server name is required")
	}

	data, err := c.loadFileAtRef(ctx, initialInventoryPath, c.branch)
	if err != nil {
		if isBitbucketStatus(err, http.StatusNotFound) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read Bitbucket control repository inventory: %w", err)
	}

	var inventory bootstrapInventory
	if err := yaml.Unmarshal(data, &inventory); err != nil {
		return "", false, fmt.Errorf("decode Bitbucket inventory YAML: %w", err)
	}
	if inventory.Servers == nil {
		return "", false, errors.New("inventory must contain a servers mapping")
	}

	server, exists := inventory.Servers[serverName]
	if !exists {
		return "", false, nil
	}
	if !isBootstrapUUIDv4(server.ID) {
		return "", false, fmt.Errorf("registered server %q has an invalid UUIDv4", serverName)
	}
	return server.ID, true, nil
}

func (c *HTTPClient) BootstrapControlRepository(
	ctx context.Context,
	serverName string,
	serverID string,
) error {
	if c == nil || c.client == nil {
		return errors.New("Bitbucket client is required")
	}
	if strings.TrimSpace(serverName) == "" ||
		strings.TrimSpace(serverName) != serverName {
		return errors.New("server name is required and must not contain surrounding whitespace")
	}
	if strings.ContainsAny(serverName, "\r\n\t") {
		return errors.New("server name contains invalid whitespace")
	}
	if !isBootstrapUUIDv4(serverID) {
		return errors.New("server ID must be a valid UUIDv4")
	}
	if c.branch == "" {
		return errors.New("Bitbucket branch is required for repository bootstrap")
	}

	inventoryData, err := c.loadFileAtRef(ctx, initialInventoryPath, c.branch)
	if err != nil {
		if !isBitbucketStatus(err, http.StatusNotFound) {
			return fmt.Errorf("check control repository inventory: %w", err)
		}
		if err := c.ensureRepositoryIsEmpty(ctx); err != nil {
			return err
		}

		inventoryData, _, err = addBootstrapServer(
			[]byte("servers: {}\n"),
			serverName,
			serverID,
		)
		if err != nil {
			return fmt.Errorf("create initial inventory: %w", err)
		}
		if err := c.writeBootstrapFile(
			ctx,
			initialInventoryPath,
			inventoryData,
			"Initialize GitGate control repository",
		); err != nil {
			return fmt.Errorf("create initial inventory: %w", err)
		}
	} else {
		updated, changed, updateErr := addBootstrapServer(
			inventoryData,
			serverName,
			serverID,
		)
		if updateErr != nil {
			return fmt.Errorf("validate control repository inventory: %w", updateErr)
		}
		if changed {
			if err := c.writeBootstrapFile(
				ctx,
				initialInventoryPath,
				updated,
				"Register GitGate server "+serverName,
			); err != nil {
				return fmt.Errorf("register GitGate server: %w", err)
			}
		}
	}

	if err := c.ensureInitialAccessFile(ctx); err != nil {
		return fmt.Errorf("initialize access directory: %w", err)
	}
	return nil
}

func (c *HTTPClient) loadBootstrapRepository(
	ctx context.Context,
) (bootstrapRepositoryResponse, error) {
	var repository bootstrapRepositoryResponse

	endpoint := strings.TrimRight(c.repositoryEndpoint(""), "/")
	request, err := c.newRequest(ctx, endpoint)
	if err != nil {
		return repository, err
	}
	body, err := c.do(request)
	if err != nil {
		return repository, err
	}
	if err := json.Unmarshal(body, &repository); err != nil {
		return repository, fmt.Errorf("decode Bitbucket repository response: %w", err)
	}
	return repository, nil
}

func (c *HTTPClient) ensureRepositoryIsEmpty(ctx context.Context) error {
	repository, err := c.loadBootstrapRepository(ctx)
	if err != nil {
		return fmt.Errorf("inspect Bitbucket control repository: %w", err)
	}
	if repository.Mainbranch != nil &&
		strings.TrimSpace(repository.Mainbranch.Name) != "" {
		return errors.New(
			"control repository is not empty but inventory.yaml is missing; refusing to initialize it",
		)
	}
	return nil
}

func (c *HTTPClient) ensureInitialAccessFile(ctx context.Context) error {
	_, err := c.loadFileAtRef(ctx, initialAccessPath, c.branch)
	if err == nil {
		return nil
	}
	if !isBitbucketStatus(err, http.StatusNotFound) {
		return err
	}
	return c.writeBootstrapFile(
		ctx,
		initialAccessPath,
		[]byte("events: []\n"),
		"Initialize GitGate access events",
	)
}

func (c *HTTPClient) writeBootstrapFile(
	ctx context.Context,
	filePath string,
	content []byte,
	message string,
) error {
	if err := validateRepositoryFilePath(filePath); err != nil {
		return err
	}

	var body bytes.Buffer
	writer := multipart.NewWriter(&body)

	header := make(textproto.MIMEHeader)
	header.Set("Content-Disposition", mime.FormatMediaType(
		"form-data",
		map[string]string{
			"name":     filePath,
			"filename": path.Base(filePath),
		},
	))
	header.Set("Content-Type", "application/octet-stream")

	file, err := writer.CreatePart(header)
	if err != nil {
		return fmt.Errorf("create Bitbucket multipart file: %w", err)
	}
	if _, err := file.Write(content); err != nil {
		return fmt.Errorf("write Bitbucket multipart file: %w", err)
	}

	if err := writer.WriteField("message", message); err != nil {
		return fmt.Errorf("write Bitbucket commit message: %w", err)
	}
	if err := writer.WriteField("branch", c.branch); err != nil {
		return fmt.Errorf("write Bitbucket target branch: %w", err)
	}
	if err := writer.Close(); err != nil {
		return fmt.Errorf("finish Bitbucket multipart request: %w", err)
	}

	endpoint, err := url.Parse(c.repositoryEndpoint("src"))
	if err != nil {
		return fmt.Errorf("build Bitbucket source URL: %w", err)
	}

	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPost,
		endpoint.String(),
		&body,
	)
	if err != nil {
		return fmt.Errorf("create Bitbucket file write request: %w", err)
	}
	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", writer.FormDataContentType())
	request.Header.Set("Authorization", "Bearer "+c.token)
	request.Header.Set("User-Agent", bitbucketAgent)

	if _, err := c.do(request); err != nil {
		return fmt.Errorf("write Bitbucket repository file %q: %w", filePath, err)
	}
	return nil
}

func addBootstrapServer(
	data []byte,
	serverName string,
	serverID string,
) ([]byte, bool, error) {
	var inventory bootstrapInventory
	if err := yaml.Unmarshal(data, &inventory); err != nil {
		return nil, false, fmt.Errorf("decode inventory YAML: %w", err)
	}
	if inventory.Servers == nil {
		return nil, false, errors.New("inventory must contain a servers mapping")
	}

	names := make([]string, 0, len(inventory.Servers))
	for name := range inventory.Servers {
		names = append(names, name)
	}
	sort.Strings(names)

	for _, name := range names {
		server := inventory.Servers[name]
		if name == serverName {
			if server.ID != serverID {
				return nil, false, fmt.Errorf(
					"server name %q is already registered with a different ID",
					serverName,
				)
			}
			return data, false, nil
		}
		if server.ID == serverID {
			return nil, false, fmt.Errorf(
				"server ID %q is already registered under name %q",
				serverID,
				name,
			)
		}
	}

	var document yaml.Node
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	if err := decoder.Decode(&document); err != nil {
		return nil, false, fmt.Errorf("decode inventory YAML document: %w", err)
	}
	if document.Kind != yaml.DocumentNode ||
		len(document.Content) != 1 ||
		document.Content[0].Kind != yaml.MappingNode {
		return nil, false, errors.New("inventory root must be a YAML mapping")
	}

	serversNode := mappingValue(document.Content[0], "servers")
	if serversNode == nil || serversNode.Kind != yaml.MappingNode {
		return nil, false, errors.New("inventory servers must be a YAML mapping")
	}

	nameNode := &yaml.Node{
		Kind: yaml.ScalarNode, Tag: "!!str", Value: serverName,
	}
	serverNode := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
		Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "id"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: serverID},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "status"},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: string(domain.ServerStatusActive)},
			{Kind: yaml.ScalarNode, Tag: "!!str", Value: "tags"},
			{Kind: yaml.SequenceNode, Tag: "!!seq"},
		},
	}
	serversNode.Content = append(serversNode.Content, nameNode, serverNode)

	updated, err := yaml.Marshal(&document)
	if err != nil {
		return nil, false, fmt.Errorf("encode updated inventory: %w", err)
	}
	return updated, true, nil
}

func mappingValue(node *yaml.Node, key string) *yaml.Node {
	if node == nil || node.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(node.Content); i += 2 {
		if node.Content[i].Value == key {
			return node.Content[i+1]
		}
	}
	return nil
}

func isBitbucketStatus(err error, statusCode int) bool {
	return err != nil &&
		strings.Contains(err.Error(), fmt.Sprintf("HTTP %d", statusCode))
}

func isBootstrapUUIDv4(value string) bool {
	if len(value) != 36 {
		return false
	}
	for i := 0; i < len(value); i++ {
		switch i {
		case 8, 13, 18, 23:
			if value[i] != '-' {
				return false
			}
		default:
			char := value[i]
			if !((char >= '0' && char <= '9') ||
				(char >= 'a' && char <= 'f') ||
				(char >= 'A' && char <= 'F')) {
				return false
			}
		}
	}
	if value[14] != '4' {
		return false
	}
	switch value[19] {
	case '8', '9', 'a', 'A', 'b', 'B':
		return true
	default:
		return false
	}
}
