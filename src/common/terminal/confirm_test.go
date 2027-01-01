package terminal

import (
	"bufio"
	"bytes"
	"testing"

	"github.com/apimgr/ipgaze/src/config"
)

func TestPromptBooleanUsesTruthWordsAndRetriesInvalidInput(t *testing.T) {
	tests := []struct {
		name        string
		input       string
		want        bool
		wantInvalid bool
	}{
		{name: "international affirmative", input: "maybe\noui\n", want: true, wantInvalid: true},
		{name: "negative", input: "non\n", want: false},
		{name: "empty defaults to no", input: "\n", want: false},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			var output bytes.Buffer
			got, err := PromptBoolean(bufio.NewReader(bytes.NewBufferString(test.input)), &output, "Continue? ", "Invalid response.", config.ParseBool)
			if err != nil {
				t.Fatalf("PromptBoolean() error = %v", err)
			}
			if got != test.want {
				t.Fatalf("PromptBoolean() = %t, want %t", got, test.want)
			}
			if gotInvalid := bytes.Contains(output.Bytes(), []byte("Invalid response.")); gotInvalid != test.wantInvalid {
				t.Fatalf("invalid response message present = %t, want %t", gotInvalid, test.wantInvalid)
			}
		})
	}
}
