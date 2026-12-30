package main

import (
	"log"

	"mypassword/internal/desktop"
)

func main() {
	model, err := desktop.New()
	if err != nil {
		log.Fatal(err)
	}
	keepRunning, err := model.StartSingleInstance()
	if err != nil {
		log.Print(err)
		return
	}
	if !keepRunning {
		return
	}
	if err := model.Run(); err != nil {
		log.Fatal(err)
	}
}
