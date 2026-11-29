// The Go peer of tools/forms_interop.sh (design §8 step 82): Go's mime/multipart and net/url
// post forms to colibri's test-only server, and read the forms that the server writes.
//
//	go_forms post <url> <file> <file name>   posts two fields and the file as multipart/form-data
//	go_forms pairs <url>                     posts three pairs as application/x-www-form-urlencoded
//	go_forms read-form <url>                 fetches a multipart/form-data body and reports its parts
//	go_forms read-pairs <url>                fetches a body of pairs and reports them
//
// A post prints the response's status and its body. A read prints one line for each part, as
// the server's `POST /form` reports one, or one line for each pair in the order of its names.
package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"sort"
)

// The fields and the pairs that the peer posts. tools/forms_interop.sh states the same values.
const (
	title = "Holiday pictures"
	note  = "Taken at the beach.\r\nThe second line."
)

var pairs = url.Values{
	"album": {"Summer 2026 & more"},
	"sum":   {"1+1=2 at 100%"},
	"empty": {""},
}

func main() {
	if len(os.Args) < 3 {
		fail("usage: go_forms post|pairs|read-form|read-pairs <url> [<file> <file name>]")
	}
	address := os.Args[2]
	var err error
	switch os.Args[1] {
	case "post":
		if len(os.Args) != 5 {
			fail("usage: go_forms post <url> <file> <file name>")
		}
		err = post(address, os.Args[3], os.Args[4])
	case "pairs":
		err = postPairs(address)
	case "read-form":
		err = readForm(address)
	case "read-pairs":
		err = readPairs(address)
	default:
		fail("unknown command " + os.Args[1])
	}
	if err != nil {
		fail(err.Error())
	}
}

func fail(message string) {
	fmt.Fprintln(os.Stderr, "go_forms: "+message)
	os.Exit(1)
}

// post writes the form with mime/multipart's writer, and posts it.
func post(address, path, name string) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	var body bytes.Buffer
	writer := multipart.NewWriter(&body)
	if err := writeParts(writer, name, content); err != nil {
		return err
	}
	response, err := http.Post(address, writer.FormDataContentType(), &body)
	if err != nil {
		return err
	}
	return printResponse(response)
}

func writeParts(writer *multipart.Writer, name string, content []byte) error {
	if err := writer.WriteField("title", title); err != nil {
		return err
	}
	if err := writer.WriteField("note", note); err != nil {
		return err
	}
	file, err := writer.CreateFormFile("picture", name)
	if err != nil {
		return err
	}
	if _, err := file.Write(content); err != nil {
		return err
	}
	return writer.Close()
}

func postPairs(address string) error {
	response, err := http.PostForm(address, pairs)
	if err != nil {
		return err
	}
	return printResponse(response)
}

func printResponse(response *http.Response) error {
	defer response.Body.Close()
	fmt.Printf("status %d\n", response.StatusCode)
	_, err := io.Copy(os.Stdout, response.Body)
	return err
}

// readForm reads the response's parts with mime/multipart's reader.
func readForm(address string) error {
	response, err := http.Get(address)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	mediaType, parameters, err := mime.ParseMediaType(response.Header.Get("Content-Type"))
	if err != nil {
		return err
	}
	if mediaType != "multipart/form-data" {
		return fmt.Errorf("the media type is %q", mediaType)
	}
	reader := multipart.NewReader(response.Body, parameters["boundary"])
	for {
		part, err := reader.NextRawPart()
		if err == io.EOF {
			return nil
		}
		if err != nil {
			return err
		}
		if err := printPart(part); err != nil {
			return err
		}
	}
}

func printPart(part *multipart.Part) error {
	hash := sha256.New()
	count, err := io.Copy(hash, part)
	if err != nil {
		return err
	}
	fmt.Printf("name=%s filename=%s type=%s bytes=%d sha256=%x\n",
		part.FormName(), orDash(part.FileName()), orDash(part.Header.Get("Content-Type")), count, hash.Sum(nil))
	return nil
}

func orDash(value string) string {
	if value == "" {
		return "-"
	}
	return value
}

// readPairs reads the response's pairs with net/url's parser.
func readPairs(address string) error {
	response, err := http.Get(address)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		return err
	}
	values, err := url.ParseQuery(string(body))
	if err != nil {
		return err
	}
	names := make([]string, 0, len(values))
	for name := range values {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		fmt.Printf("%s=%s\n", name, values.Get(name))
	}
	return nil
}
