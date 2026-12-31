package config

import (
	"strings"

	"gopkg.in/yaml.v3"
)

func removeEmptyGeneratedConfigNode(root *yaml.Node, path string) {
	node := findConfigNode(root, path)
	if node != nil && node.Kind == yaml.MappingNode && len(node.Content) == 0 {
		removeGeneratedConfigNode(root, path)
	}
}

func moveGeneratedConfigNode(root *yaml.Node, oldPath, newPath string) bool {
	oldNode := findConfigNode(root, oldPath)
	if oldNode == nil {
		return false
	}
	newNode := findConfigNode(root, newPath)
	if newNode == nil {
		setConfigNode(root, newPath, cloneYAMLNode(oldNode))
	} else if oldNode.Kind == yaml.MappingNode && newNode.Kind == yaml.MappingNode {
		mergeMissingConfigNodes(newNode, oldNode)
	}
	removeGeneratedConfigNode(root, oldPath)
	return true
}

func mergeMissingConfigNodes(dst, src *yaml.Node) {
	if dst.Kind == yaml.SequenceNode && src.Kind == yaml.SequenceNode {
		for index, value := range src.Content {
			if index >= len(dst.Content) {
				dst.Content = append(dst.Content, cloneYAMLNode(value))
			} else if dst.Content[index].Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
				mergeMissingConfigNodes(dst.Content[index], value)
			}
		}
		return
	}
	if dst.Kind != yaml.MappingNode || src.Kind != yaml.MappingNode {
		return
	}
	for index := 0; index+1 < len(src.Content); index += 2 {
		key, value := src.Content[index], src.Content[index+1]
		existing := findConfigNode(dst, key.Value)
		if existing == nil {
			dst.Content = append(dst.Content, cloneYAMLNode(key), cloneYAMLNode(value))
		} else if existing.Kind == yaml.MappingNode && value.Kind == yaml.MappingNode {
			mergeMissingConfigNodes(existing, value)
		}
	}
}

func removeGeneratedConfigNode(root *yaml.Node, path string) bool {
	parts := strings.Split(path, ".")
	parent := root
	for _, part := range parts[:len(parts)-1] {
		parent = findConfigNode(parent, part)
		if parent == nil {
			return false
		}
	}
	if parent.Kind != yaml.MappingNode {
		return false
	}
	key := parts[len(parts)-1]
	for index := 0; index+1 < len(parent.Content); index += 2 {
		if parent.Content[index].Value == key {
			parent.Content = append(parent.Content[:index], parent.Content[index+2:]...)
			return true
		}
	}
	return false
}
