package gitlab

import (
	"bytes"
	"context"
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

type bootstrapProjectResponse struct {
	Archived    bool `json:"archived"`
	Permissions struct {
		ProjectAccess *struct {
			AccessLevel int `json:"access_level"`
		} `json:"project_access"`
		GroupAccess *struct {
			AccessLevel int `json:"access_level"`
		} `json:"group_access"`
	} `json:"permissions"`
}

type bootstrapFileRequest struct {
	Branch        string `json:"branch"`
	Content       string `json:"content"`
	CommitMessage string `json:"commit_message"`
	LastCommitID  string `json:"last_commit_id,omitempty"`
}

type bootstrapInventory struct {
	Servers map[string]bootstrapServer `yaml:"servers"`
}

type bootstrapServer struct {
	ID     string              `yaml:"id"`
	Status domain.ServerStatus `yaml:"status"`
	Tags   []string            `yaml:"tags"`
}

// ValidateWriteAccess checks that the authenticated user can write to
// the configured GitLab project.
func (c *HTTPClient) ValidateWriteAccess(ctx context.Context) error {
	if c == nil || c.client == nil {
		return errors.New("GitLab client is required")
	}

	request, err := c.newRequest(
		ctx,
		http.MethodGet,
		c.projectEndpoint(""),
	)
	if err != nil {
		return err
	}

	body, _, err := c.do(request)
	if err != nil {
		return fmt.Errorf("validate GitLab repository write access: %w", err)
	}

	var project bootstrapProjectResponse
	if err := json.Unmarshal(body, &project); err != nil {
		return fmt.Errorf("decode GitLab project permissions: %w", err)
	}

	if project.Archived {
		return errors.New("GitLab project is archived")
	}

	accessLevel := 0
	if project.Permissions.ProjectAccess != nil {
		accessLevel = project.Permissions.ProjectAccess.AccessLevel
	}
	if project.Permissions.GroupAccess != nil &&
		project.Permissions.GroupAccess.AccessLevel > accessLevel {
		accessLevel = project.Permissions.GroupAccess.AccessLevel
	}

	// GitLab Developer (30) is the minimum role that can push to a
	// repository. Branch protection and token scopes are checked again
	// by the actual bootstrap write operations.
	if accessLevel < 30 {
		return fmt.Errorf(
			"GitLab project write access is insufficient: Developer role or higher is required (access level: %d)",
			accessLevel,
		)
	}

	return nil
}

// ValidateReadAccess verifies that the configured branch can be read.
func (c *HTTPClient) ValidateReadAccess(ctx context.Context) error {
	if c == nil || c.client == nil {
		return errors.New("GitLab client is required")
	}

	if _, err := c.latestCommitSHA(ctx); err != nil {
		return fmt.Errorf("validate GitLab repository read access: %w", err)
	}

	return nil
}

// FindRegisteredServerID returns the ID of a server registered under
// serverName in inventory.yaml.
func (c *HTTPClient) FindRegisteredServerID(
	ctx context.Context,
	serverName string,
) (string, bool, error) {
	if strings.TrimSpace(serverName) == "" {
		return "", false, errors.New("server name is required")
	}

	data, err := c.loadFileAtRef(
		ctx,
		initialInventoryPath,
		c.branch,
	)
	if err != nil {
		if isGitLabStatus(err, http.StatusNotFound) {
			return "", false, nil
		}
		return "", false, fmt.Errorf("read GitLab control repository inventory: %w", err)
	}

	var inventory bootstrapInventory
	if err := yaml.Unmarshal(data, &inventory); err != nil {
		return "", false, fmt.Errorf("decode GitLab inventory YAML: %w", err)
	}
	if inventory.Servers == nil {
		return "", false, errors.New("inventory must contain a servers mapping")
	}

	server, exists := inventory.Servers[serverName]
	if !exists {
		return "", false, nil
	}
	if !isBootstrapUUIDv4(server.ID) {
		return "", false, fmt.Errorf(
			"registered server %q has an invalid UUIDv4",
			serverName,
		)
	}

	return server.ID, true, nil
}

// BootstrapControlRepository initializes the control repository and registers
// the current GitGate server. Existing files are not overwritten.
func (c *HTTPClient) BootstrapControlRepository(
	ctx context.Context,
	serverName string,
	serverID string,
) error {
	if c == nil || c.client == nil {
		return errors.New("GitLab client is required")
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
		return errors.New("GitLab branch is required for repository bootstrap")
	}

	inventoryData, err := c.loadFileAtRef(
		ctx,
		initialInventoryPath,
		c.branch,
	)
	if err != nil {
		if !isGitLabStatus(err, http.StatusNotFound) {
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
			false,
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
			commitID, commitErr := c.latestCommitSHA(ctx)
			if commitErr != nil {
				return fmt.Errorf("resolve GitLab branch commit: %w", commitErr)
			}
			if err := c.writeBootstrapFile(
				ctx,
				initialInventoryPath,
				updated,
				commitID,
				"Register GitGate server "+serverName,
				true,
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
	endpoint := c.projectEndpoint("repository/tree")
	request, err := c.newRequest(ctx, http.MethodGet, endpoint)
	if err != nil {
		return err
	}

	query := request.URL.Query()
	query.Set("ref", c.branch)
	query.Set("per_page", "100")
	query.Set("page", "1")
	request.URL.RawQuery = query.Encode()

	body, _, err := c.do(request)
	if err != nil {
		return fmt.Errorf("inspect GitLab control repository: %w", err)
	}

	var entries []treeEntry
	if err := json.Unmarshal(body, &entries); err != nil {
		return fmt.Errorf("decode GitLab repository root: %w", err)
	}
	if entries == nil {
		return errors.New("GitLab repository tree response must be an array")
	}
	if len(entries) != 0 {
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
	if !isGitLabStatus(err, http.StatusNotFound) {
		return err
	}

	return c.writeBootstrapFile(
		ctx,
		initialAccessPath,
		[]byte("events: []\n"),
		"",
		"Initialize GitGate access events",
		false,
	)
}

func (c *HTTPClient) writeBootstrapFile(
	ctx context.Context,
	filePath string,
	content []byte,
	lastCommitID string,
	message string,
	update bool,
) error {
	if err := validateRepositoryFilePath(filePath); err != nil {
		return err
	}

	payload := bootstrapFileRequest{
		Branch:        c.branch,
		Content:       string(content),
		CommitMessage: message,
		LastCommitID:  lastCommitID,
	}

	body, err := json.Marshal(payload)
	if err != nil {
		return fmt.Errorf("encode GitLab file request: %w", err)
	}

	method := http.MethodPost
	if update {
		method = http.MethodPut
	}

	endpoint := c.projectEndpoint(
		"repository/files/" + url.PathEscape(filePath),
	)
	request, err := http.NewRequestWithContext(
		ctx,
		method,
		endpoint,
		bytes.NewReader(body),
	)
	if err != nil {
		return fmt.Errorf("create GitLab file write request: %w", err)
	}

	request.Header.Set("Accept", "application/json")
	request.Header.Set("Content-Type", "application/json")
	request.Header.Set("PRIVATE-TOKEN", c.token)
	request.Header.Set("User-Agent", gitLabUserAgent)

	if _, _, err := c.do(request); err != nil {
		return fmt.Errorf("write GitLab repository file %q: %w", filePath, err)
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

func isGitLabStatus(err error, statusCode int) bool {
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
