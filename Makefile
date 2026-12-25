IMG ?= ghcr.io/chrisjhchung/tailnet-policy-operator:dev
LOCALBIN := $(CURDIR)/bin
CONTROLLER_GEN := $(LOCALBIN)/controller-gen
SETUP_ENVTEST := $(LOCALBIN)/setup-envtest
ENVTEST_K8S_VERSION ?= 1.33.0
CONTROLLER_TOOLS_VERSION ?= latest
GOLANGCI_LINT_VERSION ?= v2.1.6
PLATFORMS ?= linux/amd64,linux/arm64

.PHONY: all
all: build

##@ Development

.PHONY: manifests
manifests: $(CONTROLLER_GEN) ## Generate CRDs and RBAC.
	$(CONTROLLER_GEN) rbac:roleName=tailnet-policy-operator crd paths="./..." output:crd:artifacts:config=config/crd/bases output:rbac:artifacts:config=config/rbac

.PHONY: generate
generate: $(CONTROLLER_GEN) ## Generate deepcopy code.
	$(CONTROLLER_GEN) object paths="./api/..."

.PHONY: fmt
fmt:
	go fmt ./...

.PHONY: vet
vet:
	go vet ./...

.PHONY: lint
lint: $(LOCALBIN)/golangci-lint ## Run golangci-lint.
	$(LOCALBIN)/golangci-lint run

.PHONY: test
test: manifests generate $(SETUP_ENVTEST) ## Run all tests including envtest.
	KUBEBUILDER_ASSETS="$$($(SETUP_ENVTEST) use $(ENVTEST_K8S_VERSION) --bin-dir $(LOCALBIN)/k8s -p path)" go test ./... -coverprofile cover.out

##@ Build

.PHONY: build
build: manifests generate ## Build manager and tpctl binaries.
	go build -o bin/manager ./cmd/manager
	go build -o bin/tpctl ./cmd/tpctl

.PHONY: docker-build
docker-build: ## Build the container image for the host platform.
	docker build -t $(IMG) .

.PHONY: docker-buildx
docker-buildx: ## Build and push a multi-arch image.
	docker buildx build --platform $(PLATFORMS) -t $(IMG) --push .

##@ Deployment

.PHONY: install-yaml
install-yaml: build-installer ## Alias for build-installer.

.PHONY: build-installer
build-installer: manifests $(LOCALBIN)/kustomize ## Write dist/install.yaml (CRDs, RBAC, Deployment).
	mkdir -p dist
	cd config/manager && $(LOCALBIN)/kustomize edit set image controller=$(IMG)
	$(LOCALBIN)/kustomize build config/default > dist/install.yaml

##@ Tools

$(LOCALBIN):
	mkdir -p $(LOCALBIN)

$(CONTROLLER_GEN): | $(LOCALBIN)
	GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-tools/cmd/controller-gen@$(CONTROLLER_TOOLS_VERSION)

$(SETUP_ENVTEST): | $(LOCALBIN)
	GOBIN=$(LOCALBIN) go install sigs.k8s.io/controller-runtime/tools/setup-envtest@latest

$(LOCALBIN)/kustomize: | $(LOCALBIN)
	GOBIN=$(LOCALBIN) go install sigs.k8s.io/kustomize/kustomize/v5@latest

$(LOCALBIN)/golangci-lint: | $(LOCALBIN)
	GOBIN=$(LOCALBIN) go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@$(GOLANGCI_LINT_VERSION)
