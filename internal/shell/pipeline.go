package shell

// PipelineStages splits the words of a command-mode reading (LexPOSIXCommands,
// LexPowerShellCommands or LexCmdCommands) at its pipe operators. ok is false when the
// reading holds any other control operator, such as ;, &&, || or a newline. A pipe at
// either end or two pipes in a row give an empty stage.
func PipelineStages(words []string) (stages [][]string, ok bool) {
	start := 0
	for i := 0; i <= len(words); i++ {
		if i < len(words) {
			switch words[i] {
			case commandSeparator:
				return nil, false
			case pipelineSeparator:
			default:
				continue
			}
		}
		stages = append(stages, words[start:i])
		start = i + 1
	}
	return stages, true
}

// CommandSegments splits the words of a command-mode reading at every control operator:
// pipes as well as command separators such as ;, &&, || or a newline. Empty segments are
// left out.
func CommandSegments(words []string) (segments [][]string) {
	start := 0
	for i := 0; i <= len(words); i++ {
		if i < len(words) && words[i] != commandSeparator && words[i] != pipelineSeparator {
			continue
		}
		if i > start {
			segments = append(segments, words[start:i])
		}
		start = i + 1
	}
	return segments
}
