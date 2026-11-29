package installstats

import (
	"errors"
	"os"
	"path/filepath"
)

func writeTemp(path string, data []byte) (string, error) {
	f, err := os.CreateTemp(filepath.Dir(path), ".installstats-*")
	if err != nil {
		return "", err
	}
	_, err = f.Write(data)
	if err == nil {
		err = f.Sync()
	}
	if err = errors.Join(err, f.Close()); err != nil {
		os.Remove(f.Name())
		return "", err
	}
	return f.Name(), nil
}

func replaceFile(path string, data []byte) error {
	return saveFile(path, data, true)
}

func createFile(path string, data []byte) error {
	return saveFile(path, data, false)
}

func saveFile(path string, data []byte, replace bool) error {
	temp, err := writeTemp(path, data)
	if err != nil {
		return err
	}
	defer os.Remove(temp)
	return publishFile(temp, path, replace)
}
