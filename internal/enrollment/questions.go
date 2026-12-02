package enrollment

import (
	"encoding/json"
	"errors"
	"fmt"

	"rdp-2fa/internal/storage"
)

// RecoveryQuestion identifiers are persisted, while their prompt text remains
// presentation data. Keep identifiers stable across releases.
type RecoveryQuestion struct {
	ID     string `json:"id"`
	Prompt string `json:"prompt"`
}

var recoveryQuestions = []RecoveryQuestion{
	{ID: "first_school", Prompt: "What was the name of your first school?"},
	{ID: "first_pet", Prompt: "What was the name of your first pet?"},
	{ID: "birth_city", Prompt: "In what city were you born?"},
	{ID: "childhood_nickname", Prompt: "What was your childhood nickname?"},
	{ID: "first_car", Prompt: "What was the make of your first car?"},
	{ID: "first_employer", Prompt: "What was the name of your first employer?"},
	{ID: "favorite_teacher", Prompt: "What was the last name of a favorite teacher?"},
	{ID: "childhood_street", Prompt: "What street did you grow up on?"},
}

func RecoveryQuestions() []RecoveryQuestion {
	return append([]RecoveryQuestion(nil), recoveryQuestions...)
}

func RecoveryQuestionsFor(record storage.Record) ([]RecoveryQuestion, error) {
	questions := make([]RecoveryQuestion, len(record.Recovery))
	for i, answer := range record.Recovery {
		question, ok := questionByID(answer.Question)
		if !ok {
			return nil, ErrRecoveryFailed
		}
		questions[i] = question
	}
	if len(questions) != 3 {
		return nil, ErrRecoveryFailed
	}
	return questions, nil
}

func HashRecovery(ids, answers []string) ([]storage.Recovery, error) {
	if len(ids) != 3 || len(answers) != 3 {
		return nil, errors.New("choose and answer exactly three recovery questions")
	}
	known := make(map[string]bool, len(recoveryQuestions))
	for _, question := range recoveryQuestions {
		known[question.ID] = true
	}
	seen := make(map[string]bool, 3)
	stored := make([]storage.Recovery, 3)
	for i, id := range ids {
		if !known[id] || seen[id] {
			return nil, errors.New("recovery questions must be valid and unique")
		}
		seen[id] = true
		hash, err := HashAnswer(answers[i])
		if err != nil {
			return nil, fmt.Errorf("recovery answer %d: %w", i+1, err)
		}
		serialized, err := json.Marshal(hash)
		if err != nil {
			return nil, err
		}
		stored[i] = storage.Recovery{Question: id, AnswerHash: string(serialized)}
	}
	return stored, nil
}

func VerifyStoredRecovery(record storage.Record, answers []string) error {
	if len(record.Recovery) != 3 || len(answers) != 3 {
		return ErrRecoveryFailed
	}
	hashes := make([]AnswerHash, 3)
	for i, item := range record.Recovery {
		if _, ok := questionByID(item.Question); !ok {
			return ErrRecoveryFailed
		}
		if err := json.Unmarshal([]byte(item.AnswerHash), &hashes[i]); err != nil {
			return ErrRecoveryFailed
		}
	}
	return VerifyAnswers(hashes, answers)
}

func questionByID(id string) (RecoveryQuestion, bool) {
	for _, question := range recoveryQuestions {
		if question.ID == id {
			return question, true
		}
	}
	return RecoveryQuestion{}, false
}
