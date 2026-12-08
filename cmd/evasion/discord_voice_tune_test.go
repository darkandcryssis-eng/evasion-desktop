package main

import (
	"path/filepath"
	"testing"
	"time"
)

func TestVoiceTunerRotatesOnSilenceAndKeepsAnsweredRecipe(t *testing.T) {
	path := filepath.Join(t.TempDir(), "voice-recipe.txt")
	tuner := newVoiceTuner(path)
	now := time.Unix(1000, 0)
	for i := 0; i < voiceTuneMisses; i++ {
		if r, changed := tuner.request(now); changed || r.name != voiceRecipes[0].name {
			t.Fatalf("request %d: recipe %q changed=%v", i, r.name, changed)
		}
		now = now.Add(time.Second)
	}
	r, changed := tuner.request(now)
	if !changed || r.name != voiceRecipes[1].name {
		t.Fatalf("after %d unanswered requests: recipe %q changed=%v", voiceTuneMisses, r.name, changed)
	}
	tuner.reply()
	for i := 0; i < voiceTuneMisses-1; i++ {
		now = now.Add(time.Second)
		if _, changed := tuner.request(now); changed {
			t.Fatal("recipe changed before enough unanswered requests")
		}
	}
	// Ответ на запрос способ ещё не закрепляет: закрепляет идущий звук.
	if got := newVoiceTuner(path).recipe().name; got != voiceRecipes[0].name {
		t.Fatalf("recipe persisted on a mere discovery reply: %q", got)
	}
	if tuner.flowAlive("no-such") || !tuner.flowAlive(voiceRecipes[1].name) || tuner.flowAlive(voiceRecipes[1].name) {
		t.Fatal("only the first live flow on the current recipe is reported")
	}
	if got := newVoiceTuner(path).recipe().name; got != voiceRecipes[1].name {
		t.Fatalf("next run starts with %q", got)
	}
	tuner.adopt("cover-stun")
	if got := newVoiceTuner(path).recipe().name; got != "cover-stun" || tuner.recipe().name != "cover-stun" {
		t.Fatalf("adopted recipe not kept: %q", got)
	}
}

func TestVoiceTunerIgnoresBurstBeforeReplyWait(t *testing.T) {
	tuner := newVoiceTuner("")
	now := time.Unix(1000, 0)
	for i := 0; i < 10; i++ {
		if _, changed := tuner.request(now); changed {
			t.Fatal("a burst within the reply wait changed the recipe")
		}
	}
}
