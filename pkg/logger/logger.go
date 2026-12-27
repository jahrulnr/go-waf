package logger

import (
	"encoding/json"
	"fmt"
	"io"
	"log"
	"runtime"
	"strings"

	"github.com/sirupsen/logrus"
)

const (
	DEBUG = "debug"
	INFO  = "info"
	WARN  = "warn"
	ERROR = "error"
	PANIC = "panic"
	FATAL = "fatal"
)

var driver = logrus.New()

// Entry is one message. It is written by the method that names its level.
type Entry struct {
	caller string
	logs   []any
}

func SetLevel(level string) {
	switch strings.ToLower(level) {
	case DEBUG:
		driver.SetLevel(logrus.DebugLevel)
	case INFO:
		driver.SetLevel(logrus.InfoLevel)
	case WARN:
		driver.SetLevel(logrus.WarnLevel)
	case ERROR:
		driver.SetLevel(logrus.ErrorLevel)
	case PANIC:
		driver.SetLevel(logrus.PanicLevel)
	case FATAL:
		driver.SetLevel(logrus.FatalLevel)
	default:
		driver.SetLevel(logrus.GetLevel())
	}
}

func SetOutput(output io.Writer) {
	log.Println("[info] logger output is changed")
	driver.SetOutput(output)
}

func Logger(logs ...any) Entry {
	if len(logs) == 0 || logs[0] == nil {
		return Entry{}
	}
	_, filename, line, _ := runtime.Caller(1)
	return Entry{caller: fmt.Sprintf("%s:%d", filename, line), logs: logs}
}

func (e Entry) write(level logrus.Level) {
	if e.logs == nil || !driver.IsLevelEnabled(level) {
		return
	}
	logs := make([]any, len(e.logs))
	for i, x := range e.logs {
		logs[i] = printable(x)
	}
	message, err := json.Marshal(map[string]any{"caller": e.caller, "log": logs})
	if err != nil {
		driver.Error("Failed to marshal log message: " + err.Error())
		return
	}
	driver.Log(level, string(message))
}

// printable keeps the text of an error, which JSON would turn into {}.
func printable(x any) any {
	switch v := x.(type) {
	case error:
		return v.Error()
	case map[string]any:
		out := make(map[string]any, len(v))
		for k, y := range v {
			out[k] = printable(y)
		}
		return out
	}
	return x
}

func (e Entry) Debug() { e.write(logrus.DebugLevel) }
func (e Entry) Info()  { e.write(logrus.InfoLevel) }
func (e Entry) Warn()  { e.write(logrus.WarnLevel) }
func (e Entry) Error() { e.write(logrus.ErrorLevel) }

// Fatal also ends the program.
func (e Entry) Fatal() {
	e.write(logrus.FatalLevel)
	driver.Exit(1)
}
