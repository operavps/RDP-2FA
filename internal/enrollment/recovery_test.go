package enrollment

import "testing"

func TestRecoveryAnswersRequireAllThree(t *testing.T) {
	answers := []string{"Blue Cedar", "1984", "River Stone"}
	hashes := make([]AnswerHash, 3)
	for i := range answers {
		var err error
		hashes[i], err = HashAnswer(answers[i])
		if err != nil {
			t.Fatal(err)
		}
	}
	if err := VerifyAnswers(hashes, []string{" blue   cedar ", "1984", "RIVER STONE"}); err != nil {
		t.Fatal(err)
	}
	if err := VerifyAnswers(hashes, []string{"blue cedar", "wrong", "river stone"}); err != ErrRecoveryFailed {
		t.Fatalf("failure = %v", err)
	}
	if err := VerifyAnswers(hashes[:2], answers); err != ErrRecoveryFailed {
		t.Fatalf("partial answers = %v", err)
	}
}
