BINARY := refract
CMD := ./cmd/refract

.PHONY: build test coverage vet fmt bench demo clean

build:
	go build -trimpath -o $(BINARY) $(CMD)

test:
	go test -count=1 ./...

coverage:
	go test -count=1 -coverprofile=coverage.out ./...
	go tool cover -func=coverage.out

vet:
	go vet ./...

fmt:
	gofmt -w .

bench:
	go test -bench=. -benchmem -run=^$$ ./...

demo:
	go run $(CMD) demo

clean:
	rm -f $(BINARY) $(BINARY).exe coverage.out
	rm -rf dist .refract-demo
