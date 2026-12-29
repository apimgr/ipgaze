package terminal

import (
	"bufio"
	"fmt"
	"io"
)

// PromptBoolean reads a truthy/falsy confirmation, repeating after an
// unrecognized answer while input remains available.
func PromptBoolean(reader *bufio.Reader, writer io.Writer, prompt, invalidMessage string, parse func(string, bool) (bool, error)) (bool, error) {
	for {
		if _, err := fmt.Fprint(writer, prompt); err != nil {
			return false, err
		}
		answer, readErr := reader.ReadString('\n')
		if readErr != nil && readErr != io.EOF {
			return false, readErr
		}
		confirmed, parseErr := parse(answer, false)
		if parseErr != nil {
			if _, err := fmt.Fprintln(writer, invalidMessage); err != nil {
				return false, err
			}
			if readErr != nil {
				return false, readErr
			}
			continue
		}
		return confirmed, nil
	}
}
