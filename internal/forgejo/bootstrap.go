package forgejo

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

type bootstrapRepositoryResponse struct {
	Archived    bool `json:"archived"`
	Empty       bool `json:"empty"`
	Permissions *struct {
		Push  bool `json:"push"`
		Admin bool `json:"admin"`
	} `json:"permissions"`
}

type bootstrapFileResponse struct {
	Type     string `json:"type"`
	Encoding string `json:"encoding"`
	Content  string `json:"content"`
	SHA      string `json:"sha"`
}

type bootstrapFileRequest struct {
	Content string `json:"content"`
	Message string `json:"message"`
	Branch  string `json:"branch"`
	SHA     string `json:"sha,omitempty"`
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
		return errors.New("Forgejo client is required")
	}

	endpoint := strings.TrimRight(c.repositoryEndpoint(""), "/")
	request, err := c.newRequest(ctx, http.MethodGet, endpoint)
	if err != nil {
		return err
	}

	body, err := c.do(request)
	if err != nil {
		return fmt.Errorf("validate Forgejo repository write access: %w", err)
	}

	var repository bootstrapRepositoryResponse
	if err := json.Unmarshal(body, &repository); err != nil {
		return fmt.Errorf("decode Forgejo repository permissions: %w", err)
	}

	if repository.Archived {
		return errors.New("Forgejo repository is archived")
	}
	if repository.Permissions == nil ||
		(!repository.Permissions.Push && !repository.Permissions.Admin) {
		return errors.New("Forgejo repository write access is insufficient: push permission is required")
	}

	return nil
}

func (c *HTTPClient) ValidateReadAccess(ctx context.Context) error {
	if c == nil || c.client == nil {
		return errors.New("Forgejo client is required")
	}
	if _, err := c.latestCommitSHA(ctx); err != nil {
		return fmt.Errorf("validate Forgejo repository read access: %w", err)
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
		if isForgejoStatus(err, http.StatusNotFound) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read Forgejo control repository inventory: %w", err)
	}

	var inventory bootstrapInventory
	if err := yaml.Unmarshal(data, &inventory); err != nil {
		return "", false, fmt.Errorf("decode Forgejo inventory YAML: %w", err)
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
		return errors.New("Forgejo client is required")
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
		return errors.New("Forgejo branch is required for repository bootstrap")
	}

	inventoryData, inventorySHA, err := c.loadBootstrapFile(
		ctx,
		initialInventoryPath,
		c.branch,
	)
	if err != nil {
		if !isForgejoStatus(err, http.StatusNotFound) {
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
			"",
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
				inventorySHA,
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

func (c *HTTPClient) ensureRepositoryIsEmpty(ctx context.Context) error {
	endpoint := strings.TrimRight(c.repositoryEndpoint(""), "/")
	request, err := c.newRequest(ctx, http.MethodGet, endpoint)
	if err != nil {
		return err
	}

	body, err := c.do(request)
	if err != nil {
		return fmt.Errorf("inspect Forgejo control repository: %w", err)
	}

	var repository bootstrapRepositoryResponse
	if err := json.Unmarshal(body, &repository); err != nil {
		return fmt.Errorf("decode Forgejo repository information: %w", err)
	}
	if !repository.Empty {
		return errors.New(
			"control repository is not empty but inventory.yaml is missing; refusing to initialize it",
		)
	}
	return nil
}

func (c *HTTPClient) ensureInitialAccessFile(ctx context.Context) error {
	_, _, err := c.loadBootstrapFile(ctx, initialAccessPath, c.branch)
	if err == nil {
		return nil
	}
	if !isForgejoStatus(err, http.StatusNotFound) {
		return err
	}

	return c.writeBootstrapFile(
		ctx,
		initialAccessPath,
		[]byte("events: []\n"),
		"",
		"Initialize GitGate access events",
	)
}

func (c *HTTPClient) loadBootstrapFile(
	ctx context.Context,
	filePath string,
	ref string,
) ([]byte, string, error) {
	if err := validateRepositoryFilePath(filePath); err != nil {
		return nil, "", err
	}

	escapedParts := make([]string, 0, 4)
	for _, part := range strings.Split(filePath, "/") {
		escapedParts = append(escapedParts, url.PathEscape(part))
	}

	endpoint := c.repositoryEndpoint(
		"contents/" + strings.Join(escapedParts, "/"),
	)
	request, err := c.newRequest(ctx, http.MethodGet, endpoint)
	if err != nil {
		return nil, "", err
	}

	query := request.URL.Query()
	query.Set("ref", ref)
	request.URL.RawQuery = query.Encode()

	body, err := c.do(request)
	if err != nil {
		return nil, "", err
	}

	var file bootstrapFileResponse
	if err := json.Unmarshal(body, &file); err != nil {
		return nil, "", fmt.Errorf("decode Forgejo file response: %w", err)
	}
	if file.Type != "file" {
		return nil, "", fmt.Errorf("Forgejo path %q is not a file", filePath)
	}
	if file.Encoding != "base64" {
		return nil, "", fmt.Errorf("unsupported Forgejo file encoding %q", file.Encoding)
	}
	if strings.TrimSpace(file.SHA) == "" {
		return nil, "", fmt.Errorf("Forgejo file %q has no SHA", filePath)
	}

	data, err := base64.StdEncoding.DecodeString(strings.TrimSpace(file.Content))
	if err != nil {
		return nil, "", fmt.Errorf("decode Forgejo file content: %w", err)
	}
	return data, strings.TrimSpace(file.SHA), nil
}

func (c *HTTPClient) writeBootstrapFile(
	ctx context.Context,
	filePath string,
	content []byte,
	fileSHA string,
	message string,
) error {
	if err := validateRepositoryFilePath(filePath); err != nil {
		return err
	}

	payload := bootstrapFileRequest{
		Content: base64.StdEncoding.EncodeToString(content),
		Message: message,
		Branch:  c.branch,
		SHA:     fileSHA,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode Forgejo file request: %w", err)
	}

	escapedParts := make([]string, 0, 4)
	for _, part := range strings.Split(filePath, "/") {
		escapedParts = append(escapedParts, url.PathEscape(part))
	}

	endpoint := c.repositoryEndpoint(
		"contents/" + strings.Join(escapedParts, "/"),
	)
	request, err := http.NewRequestWithContext(
		ctx,
		http.MethodPut,
		endpoint,
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("create Forgejo file write request: %w", err)
	}

	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("Authorization", "token "+c.token)
	request.Header.Set("User-Agent", forgejoUserAgent)

	if _, err := c.do(request); err != nil {
		return fmt.Errorf("write Forgejo repository file %q: %w", filePath, err)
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
		Kind:  yaml.ScalarNode,
		Tag:   "!!str",
		Value: serverName,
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

func isForgejoStatus(err error, statusCode int) bool {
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
