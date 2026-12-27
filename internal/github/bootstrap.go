package github

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"sort"
	"strings"

	"github.com/anderssupertec/GitGate/internal/domain"
	"gopkg.in/yaml.v3"
)

const (
	initialInventoryPath = "inventory.yaml"
	initialAccessPath    = "access/initial.yaml"
)

type bootstrapContentsResponse struct {
	Type     string `json:"type"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
	SHA      string `json:"sha"`
}

type bootstrapFileRequest struct {
	Message string `json:"message"`
	Content string `json:"content"`
	SHA     string `json:"sha,omitempty"`
	Branch  string `json:"branch,omitempty"`
}

type bootstrapInventory struct {
	Servers map[string]bootstrapServer `yaml:"servers"`
}

type bootstrapServer struct {
	ID     string              `yaml:"id"`
	Status domain.ServerStatus `yaml:"status"`
	Tags   []string            `yaml:"tags"`
}

// BootstrapControlRepository initializes the control repository and registers
// the current GitGate server. Existing files are never overwritten unless
// inventory.yaml must be updated to add this server.
func (c *HTTPClient) BootstrapControlRepository(
	ctx context.Context,
	serverName string,
	serverID string,
) error {
	if c == nil {
		return errors.New("GitHub client is required")
	}
	if c.httpClient == nil {
		return errors.New("GitHub HTTP client is required")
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
		return errors.New("GitHub branch is required for repository bootstrap")
	}

	inventoryData, inventorySHA, err := c.getBootstrapFile(
		ctx,
		initialInventoryPath,
	)
	if err != nil {
		if !isGitHubStatus(err, http.StatusNotFound) {
			return fmt.Errorf("check control repository inventory: %w", err)
		}

		if err := c.ensureRepositoryIsEmpty(ctx); err != nil {
			return err
		}

		// Create the initial inventory with the current server already
		// registered. This avoids creating an empty file and immediately
		// updating it in a second GitHub commit.
		inventoryData, _, err = addBootstrapServer(
			[]byte("servers: {}\n"),
			serverName,
			serverID,
		)
		if err != nil {
			return fmt.Errorf("create initial inventory: %w", err)
		}

		if err := c.putBootstrapFile(
			ctx,
			initialInventoryPath,
			inventoryData,
			"",
			"Initialize GitGate control repository",
		); err != nil {
			return fmt.Errorf("create initial inventory: %w", err)
		}

		inventoryData, inventorySHA, err = c.getBootstrapFile(
			ctx,
			initialInventoryPath,
		)
		if err != nil {
			return fmt.Errorf("verify initial inventory: %w", err)
		}
	}

	updatedInventory, changed, err := addBootstrapServer(
		inventoryData,
		serverName,
		serverID,
	)
	if err != nil {
		return fmt.Errorf("validate control repository inventory: %w", err)
	}

	if changed {
		if err := c.putBootstrapFile(
			ctx,
			initialInventoryPath,
			updatedInventory,
			inventorySHA,
			"Register GitGate server "+serverName,
		); err != nil {
			return fmt.Errorf("register GitGate server: %w", err)
		}
	}

	if err := c.ensureInitialAccessFile(ctx); err != nil {
		return fmt.Errorf("initialize access directory: %w", err)
	}

	return nil
}

func (c *HTTPClient) ensureRepositoryIsEmpty(ctx context.Context) error {
	endpoint := c.repositoryContentsURL("")

	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		endpoint,
		nil,
	)
	if err != nil {
		return fmt.Errorf("create repository inspection request: %w", err)
	}

	query := request.URL.Query()
	query.Set("ref", c.branch)
	request.URL.RawQuery = query.Encode()

	c.setRequestHeaders(request)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("inspect control repository: %w", err)
	}
	defer response.Body.Close()

	body, err := readResponseBody(response.Body)
	if err != nil {
		return fmt.Errorf("read repository inspection response: %w", err)
	}

	switch response.StatusCode {
	case http.StatusNotFound:
		// GitHub returns 404 for the contents of an empty repository.
		return nil

	case http.StatusOK:
		var entries []json.RawMessage
		if err := json.Unmarshal(body, &entries); err != nil {
			return fmt.Errorf("decode repository root listing: %w", err)
		}

		if len(entries) != 0 {
			return errors.New(
				"control repository is not empty but inventory.yaml is missing; refusing to initialize it",
			)
		}

		return nil

	default:
		return formatAPIError(response.StatusCode, body)
	}
}

func (c *HTTPClient) ensureInitialAccessFile(ctx context.Context) error {
	_, _, err := c.getBootstrapFile(ctx, initialAccessPath)
	if err == nil {
		return nil
	}

	if !isGitHubStatus(err, http.StatusNotFound) {
		return err
	}

	return c.putBootstrapFile(
		ctx,
		initialAccessPath,
		[]byte("events: []\n"),
		"",
		"Initialize GitGate access events",
	)
}

func (c *HTTPClient) getBootstrapFile(
	ctx context.Context,
	filePath string,
) ([]byte, string, error) {
	endpoint := c.repositoryContentsURL(filePath)

	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodGet,
		endpoint,
		nil,
	)
	if err != nil {
		return nil, "", fmt.Errorf("create GitHub contents request: %w", err)
	}

	query := request.URL.Query()
	query.Set("ref", c.branch)
	request.URL.RawQuery = query.Encode()

	c.setRequestHeaders(request)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return nil, "", fmt.Errorf("GitHub contents request failed: %w", err)
	}
	defer response.Body.Close()

	body, err := readResponseBody(response.Body)
	if err != nil {
		return nil, "", fmt.Errorf("read GitHub contents response: %w", err)
	}

	if response.StatusCode != http.StatusOK {
		return nil, "", formatAPIError(response.StatusCode, body)
	}

	var contents bootstrapContentsResponse
	if err := json.Unmarshal(body, &contents); err != nil {
		return nil, "", fmt.Errorf("decode GitHub contents response: %w", err)
	}

	if contents.Type != "file" {
		return nil, "", fmt.Errorf("GitHub path %q is not a file", filePath)
	}
	if contents.Encoding != "base64" {
		return nil, "", fmt.Errorf(
			"unsupported GitHub file encoding %q",
			contents.Encoding,
		)
	}
	if contents.SHA == "" {
		return nil, "", fmt.Errorf("GitHub response for %q is missing SHA", filePath)
	}

	data, err := base64.StdEncoding.DecodeString(
		strings.TrimSpace(contents.Content),
	)
	if err != nil {
		return nil, "", fmt.Errorf("decode GitHub file %q: %w", filePath, err)
	}

	return data, contents.SHA, nil
}

func (c *HTTPClient) putBootstrapFile(
	ctx context.Context,
	filePath string,
	content []byte,
	sha string,
	message string,
) error {
	payload := bootstrapFileRequest{
		Message: message,
		Content: base64.StdEncoding.EncodeToString(content),
		SHA:     sha,
		Branch:  c.branch,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode GitHub file request: %w", err)
	}

	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPut,
		c.repositoryContentsURL(filePath),
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("create GitHub file update request: %w", err)
	}

	request.Header.Set("Content-Type", "application/json")
	c.setRequestHeaders(request)

	response, err := c.httpClient.Do(request)
	if err != nil {
		return fmt.Errorf("GitHub file update request failed: %w", err)
	}
	defer response.Body.Close()

	responseBody, err := readResponseBody(response.Body)
	if err != nil {
		return fmt.Errorf("read GitHub file update response: %w", err)
	}

	if response.StatusCode != http.StatusCreated &&
		response.StatusCode != http.StatusOK {
		return formatAPIError(response.StatusCode, responseBody)
	}

	return nil
}

func (c *HTTPClient) repositoryContentsURL(filePath string) string {
	endpoint := strings.TrimRight(c.baseURL, "/") +
		"/repos/" + url.PathEscape(c.owner) +
		"/" + url.PathEscape(c.repository) +
		"/contents"

	if filePath == "" {
		return endpoint
	}

	parts := strings.Split(filePath, "/")
	escaped := make([]string, 0, len(parts))
	for _, part := range parts {
		escaped = append(escaped, url.PathEscape(part))
	}

	return endpoint + "/" + strings.Join(escaped, "/")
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

	root := document.Content[0]
	serversNode := mappingValue(root, "servers")
	if serversNode == nil || serversNode.Kind != yaml.MappingNode {
		return nil, false, errors.New("inventory servers must be a YAML mapping")
	}

	nameNode := &yaml.Node{
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: serverName,
	}

	serverNode := &yaml.Node{
		Kind: yaml.MappingNode,
		Tag:  "!!map",
		Content: []*yaml.Node{
			{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: "id",
			},
			{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: serverID,
			},
			{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: "status",
			},
			{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: string(domain.ServerStatusActive),
			},
			{
				Kind:  yaml.ScalarNode,
				Tag:   "!!str",
				Value: "tags",
			},
			{
				Kind: yaml.SequenceNode,
				Tag:  "!!seq",
			},
		},
	}

	serversNode.Content = append(
		serversNode.Content,
		nameNode,
		serverNode,
	)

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

func isGitHubStatus(err error, statusCode int) bool {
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
