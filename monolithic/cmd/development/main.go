package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"maps"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"strings"
	"syscall"

	"github.com/fatih/color"
	"github.com/lamassuiot/lamassuiot/v4/backend/pkg/config"
	authzconfig "github.com/lamassuiot/lamassuiot/v4/connectors/authz/pkg/config"
	cconfig "github.com/lamassuiot/lamassuiot/v4/core/pkg/config"
	"github.com/lamassuiot/lamassuiot/v4/core/pkg/edition"
	chelpers "github.com/lamassuiot/lamassuiot/v4/core/pkg/helpers"
	"github.com/lamassuiot/lamassuiot/v4/monolithic/pkg"
	"github.com/lamassuiot/lamassuiot/v4/monolithic/pkg/eventbus/inmemory"
	"github.com/lamassuiot/lamassuiot/v4/monolithic/pkg/sampledata"
	"github.com/lamassuiot/lamassuiot/v4/sdk"
	laws "github.com/lamassuiot/lamassuiot/v4/shared/aws"
	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/dockerrunner"
	"github.com/lamassuiot/lamassuiot/v4/shared/subsystems/pkg/test/subsystems"
	mobycontainer "github.com/moby/moby/api/types/container"
	"github.com/moby/moby/api/types/network"
	mobyclient "github.com/moby/moby/client"
	"github.com/ory/dockertest/v4"
)

const readyToPKI = ` 
 ________   _______    ________   ________       ___    ___      _________   ________          ________   ___  __     ___     
|\   __  \ |\  ___ \  |\   __  \ |\   ___ \     |\  \  /  /|    |\___   ___\|\   __  \        |\   __  \ |\  \|\  \  |\  \    
\ \  \|\  \\ \   __/| \ \  \|\  \\ \  \_|\ \    \ \  \/  / /    \|___ \  \_|\ \  \|\  \       \ \  \|\  \\ \  \/  /|_\ \  \   
 \ \   _  _\\ \  \_|/__\ \   __  \\ \  \ \\ \    \ \    / /          \ \  \  \ \  \\\  \       \ \   ____\\ \   ___  \\ \  \  
  \ \  \\  \|\ \  \_|\ \\ \  \ \  \\ \  \_\\ \    \/  /  /            \ \  \  \ \  \\\  \       \ \  \___| \ \  \\ \  \\ \  \ 
   \ \__\\ _\ \ \_______\\ \__\ \__\\ \_______\ __/  / /               \ \__\  \ \_______\       \ \__\     \ \__\\ \__\\ \__\
    \|__|\|__| \|_______| \|__|\|__| \|_______||\___/ /                 \|__|   \|_______|        \|__|      \|__| \|__| \|__|
                                               \|___|/                                                                        
`

const lamassuLogo = `
                                                              ..                
                                                         ............           
                                                        ....       ....         
                                                       ...          ....        
                                                       ...          ....        
                                                       ...          ....        
 ..... .........................                                                
 ....                         ....                      ..............          
      ....                       ....                  .................        
     .....  ...................    ....                .....       .....        
                             .....   .....             ....         ....        
          .....  ...........    ....    ....           .....       .....        
           ..             ....    .....   .....        .......   .......        
                            ....     ....    ....      .......   .......        
                               ....    ....    ....     ...............         
                  ...........    ....     ....    ....    ..........    .       
                ...............     ...     ....    ....     .....    ....      
               ..................     ....     ...     ....        .......      
              ......................                             .........      
            ...    .......................................................      
            ..     .......................................................      
            ..     .......................................................      
            ..     .......................................................      
            ..     .......................................................      
            ..    ............ ........                    ...... ........      
           ..   ..........      .......                   ......   .......      
         ..     .......           .....                   .....     ......      
       .        .....              .....                 .....       .....      
                .....               .....               .....        .....      
                ..........           ........           .......       .......   
                ...........          ..........        ..........     ......... 
`

type CryptoEngineOption string

const (
	AwsSecretsManager    CryptoEngineOption = "aws-secrets"
	AwsKms               CryptoEngineOption = "aws-kms"
	Vault                CryptoEngineOption = "vault"
	Pkcs11               CryptoEngineOption = "pkcs11"
	Filesystem           CryptoEngineOption = "filesystem"
	AzureKeyVaultSecrets CryptoEngineOption = "azure-keyvault-secrets"
)

// Container ports of the wfx image: southbound (clients) and northbound (management).
const (
	wfxSouthContainerPort = "8080/tcp"
	wfxNorthContainerPort = "8081/tcp"
)

// StorageOption selects the database that backs every monolithic service.
type StorageOption string

const (
	PostgresStorage StorageOption = "postgres"
	OracleStorage   StorageOption = "oracle"
)

func (o StorageOption) subsystem() subsystems.SubsystemProvider {
	if o == OracleStorage {
		return subsystems.Oracle
	}
	return subsystems.Postgres
}

func main() {
	standardDockerPorts := flag.Bool("standard-docker-ports", true, "use standard docker ports for services (RabbitMQ, Postgres, Oracle, Vault, etc.)")
	storageEngine := flag.String("storage", string(PostgresStorage), "storage engine for all services ['postgres','oracle']")

	hsmModule := flag.String("hsm-module-path", "", "enable HSM support")

	awsIoTManager := flag.Bool("awsiot", false, "enable AWS IoT Manager")
	awsIoTManagerAKID := flag.String("awsiot-keyid", "", "AWS IoT Manager AccessKeyID")
	awsIoTManagerSAK := flag.String("awsiot-keysecret", "", "AWS IoT Manager SecretAccessKey")
	awsIoTManagerST := flag.String("awsiot-sessiontoken", "", "AWS IoT Manager SessionToken")
	awsIoTManagerRegion := flag.String("awsiot-region", "eu-west-1", "AWS IoT Manager Region")
	awsIoTManagerID := flag.String("awsiot-id", "", "AWS IoT Manager ConnectorID")
	cryptoengineOptions := flag.String("cryptoengines", "filesystem", ", separated list of crypto engines to enable ['aws-secrets','aws-kms','vault','pkcs11','filesystem', 'azure-keyvault-secrets']")
	disableMonitor := flag.Bool("disable-monitor", false, "disable crypto monitoring")
	disableEventbus := flag.Bool("disable-eventbus", false, "disable eventbus")
	disableSSE := flag.Bool("disable-sse", false, "disable SSE streaming on device events endpoint")
	useAwsEventbus := flag.Bool("use-aws-eventbus", false, "use AWS Eventbus")
	useInMemoryEventbus := flag.Bool("inmemory-eventbus", false, "use in-memory eventbus (no RabbitMQ required)")
	disableUI := flag.Bool("disable-ui", false, "Disable UI docker loading")
	disableWFX := flag.Bool("disable-wfx", false, "Disable WFX docker loading")
	sampleData := flag.Bool("sample-data", false, "populate the server with sample data for manual testing")
	enableAuthz := flag.Bool("authz", false, "enable authz service (uses the selected storage engine)")
	authzPkiSchema := flag.String("authz-pki-schema", "/home/ubuntu/dev/lamassu/lamassuiot/connectors/authz/pki.json", "path to PKI schema JSON file for authz service")
	authzSchema := flag.String("authz-schema", "/home/ubuntu/dev/lamassu/lamassuiot/connectors/authz/authz.json", "path to Authz schema JSON file for authz service")
	authzHTTPSchemas := flag.String("authz-http-schemas", "/home/ubuntu/dev/lamassu/lamassuiot/connectors/authz/examples/wfx/wfx.json", "comma-separated list of HTTP schema JSON file paths for Envoy ext_authz (e.g. ./connectors/authz/examples/wfx/http-schema.json)")
	authzProxyPrefixes := flag.String("authz-proxy-prefixes", "/api/wfx/nbi/,/api/wfx/sbi/", "comma-separated gateway path prefixes protected by monolithic ext_authz checks")
	authzPreloadDir := flag.String("authz-preload-dir", "", "directory of policy JSON files to preload into authz service (e.g. ./connectors/authz/cmd/preload)")
	authzBootstrapJSON := flag.String("authz-bootstrap", "", "inline JSON array of initial principals and policy grants ([]BootstrapEntry)")
	flag.Parse()

	storageOption, err := parseStorageOption(*storageEngine)
	if err != nil {
		log.Fatalf("could not parse storage option: %s", err)
	}
	storageSubsystem, err := storageSubsystemFor(storageOption)
	if err != nil {
		log.Fatalf("could not select storage: %s", err)
	}

	fmt.Println("===================== FLAGS ======================")

	fmt.Printf("Storage Engine: %s\n", storageOption)

	fmt.Printf("AWS IoT Manager Enabled: %v\n", *awsIoTManager)
	fmt.Printf("Sample Data Enabled: %v\n", *sampleData)
	if *awsIoTManager {
		ai := *awsIoTManagerID
		fmt.Printf("AWS IoT Manager ConnectorID: %s\n", ai)
		fmt.Printf("AWS IoT Manager AccessKey: %s\n", *awsIoTManagerAKID)
		fmt.Printf("AWS IoT Manager SecretAccessKey: %s\n", *awsIoTManagerSAK)
		fmt.Printf("AWS IoT Manager SessionToken: %s\n", *awsIoTManagerST)
		fmt.Printf("AWS IoT Manager Region: %s\n", *awsIoTManagerRegion)
	}

	if *hsmModule != "" {
		fmt.Printf("HSM - PKCS11 Module Driver: %s\n", *hsmModule)
	}

	// By default, all crypto engines are enabled
	cryptoengineOptionsMap := map[CryptoEngineOption]struct{}{
		AwsSecretsManager:    {},
		AwsKms:               {},
		Vault:                {},
		Pkcs11:               {},
		Filesystem:           {},
		AzureKeyVaultSecrets: {},
	}

	if (*cryptoengineOptions) != "" {
		var err error
		cryptoengineOptionsMap, err = parseCryptoEngineOptions(*cryptoengineOptions)
		if err != nil {
			log.Fatalf("could not parse crypto engine options: %s", err)
		}
		fmt.Printf("Crypto Engines: %v\n", cryptoengineOptionsMap)
	}
	// storageTeardown removes the storage container. The Oracle container is
	// not labelled for the monolithic group, so the label sweep below misses it.
	var storageTeardown func()
	cleanup := func() {
		fmt.Println("========== CLEANING UP ==========")

		if storageTeardown != nil {
			storageTeardown()
		}

		cli, err := mobyclient.New(mobyclient.FromEnv)
		if err != nil {
			fmt.Println("could not create docker client: ", err)
			return
		}
		defer cli.Close()

		ctx := context.Background()

		// List all containers (running or not)
		result, err := cli.ContainerList(ctx, mobyclient.ContainerListOptions{
			All: true,
		})
		if err != nil {
			log.Fatalf("Could not list containers: %s", err)
		}

		// Label to match
		targetLabel := "group"
		targetValue := "lamassuiot-monolithic"

		for _, c := range result.Items {
			labels := c.Labels
			if val, ok := labels[targetLabel]; ok && val == targetValue {
				log.Printf("Found container %s with label %s=%s", c.ID, targetLabel, targetValue)

				// Stop the container
				_, err := cli.ContainerStop(ctx, c.ID, mobyclient.ContainerStopOptions{})
				if err != nil {
					log.Printf("Error stopping container %s: %v", c.ID, err)
				} else {
					log.Printf("Stopped container %s", c.ID)
				}

				// Remove the container
				_, err = cli.ContainerRemove(ctx, c.ID, mobyclient.ContainerRemoveOptions{
					Force: true,
				})
				if err != nil {
					log.Printf("Error removing container %s: %v", c.ID, err)
				} else {
					log.Printf("Removed container %s", c.ID)
				}
			}
		}
	}

	//capture future panics
	defer func() {
		if err := recover(); err != nil {
			printWColor(" !! Panic !! ", color.FgWhite, color.BgRed)
			fmt.Println(err)
			fmt.Println()

			printWColor("cleaning up", color.FgRed, color.BgBlack)
			fmt.Println()

			cleanup()
		}
	}()

	//capture CTRL+C
	c := make(chan os.Signal, 1)
	signal.Notify(c, os.Interrupt, syscall.SIGINT, syscall.SIGTERM)
	go func() {
		for range c {
			// sig is a ^C, handle it
			fmt.Println("ctrl+c triggered. Cleaning up")
			cleanup()
			os.Exit(0)
		}
	}()

	fmt.Println("========== LAUNCHING AUXILIARY SERVICES ==========")

	// Register monolithic-specific engines
	if *useInMemoryEventbus {
		inmemory.Register()
	}

	fmt.Println("Storage Engine")

	fmt.Printf(">> launching docker: %s ...\n", storageOption)
	storageSubsystem.Prepare([]string{"ca", "alerts", "dmsmanager", "devicemanager", "va", "kms", "authz"})
	backend, err := storageSubsystem.Run(*standardDockerPorts)
	if err != nil {
		log.Fatalf("could not launch %s: %s", storageOption, err)
	}
	storageTeardown = backend.AfterSuite

	storageConfig := backend.Config.(cconfig.PluggableStorageEngine)

	if storageOption == OracleStorage {
		fmt.Printf(" 	-- oracle connect string: %s\n", storageConfig.Config["connect_string"])
	} else {
		fmt.Printf(" 	-- postgres port: %d\n", storageConfig.Config["port"].(int))
	}
	fmt.Printf(" 	-- %s user: %s\n", storageOption, storageConfig.Config["username"])
	fmt.Printf(" 	-- %s pass: %s\n", storageOption, storageConfig.Config["password"])

	storageConfig.LogLevel = cconfig.Trace
	fmt.Println("Crypto Engines")

	var vaultCryptoEngine cconfig.CryptoEngineConfig
	rootToken := ""
	if _, ok := cryptoengineOptionsMap[Vault]; ok {
		fmt.Println(">> launching docker: Hashicorp Vault ...")
		vaultSubsystem, err := subsystems.GetSubsystemBuilder[subsystems.Subsystem](subsystems.Vault).Run(*standardDockerPorts)
		if err != nil {
			log.Fatalf("could not launch Hashicorp Vault: %s", err)
		}

		vaultCryptoEngine := vaultSubsystem.Config.(cconfig.CryptoEngineConfig)

		port := (vaultCryptoEngine.Config)["port"].(int)
		rootToken = (*vaultSubsystem.Extra)["rootToken"].(string)

		fmt.Printf(" 	-- vault port: %d\n", port)
		fmt.Printf(" 	-- vault root token: %s\n", rootToken)
	}

	_, awsSecretsEnabled := cryptoengineOptionsMap[AwsSecretsManager]
	_, awsKmsEnabled := cryptoengineOptionsMap[AwsKms]
	var awsBaseCryptoEngine cconfig.CryptoEngineConfig
	if awsSecretsEnabled || awsKmsEnabled {
		fmt.Println(">> launching docker: AWS Platform (Secrets Manager + KMS) ...")
		awsSubsystem, err := subsystems.GetSubsystemBuilder[subsystems.Subsystem](subsystems.Aws).Run(*standardDockerPorts)
		if err != nil {
			log.Fatalf("could not launch AWS Platform: %s", err)
		}

		awsBaseCryptoEngine = awsSubsystem.Config.(cconfig.CryptoEngineConfig)
	}

	hsmModulePath := *hsmModule
	var pkcs11Cfg cconfig.CryptoEngineConfig
	if _, ok := cryptoengineOptionsMap[Pkcs11]; ok && hsmModulePath != "" {
		fmt.Println(">> launching docker: SoftHSM ...")
		pkcs11SubsystemBuilder := subsystems.GetSubsystemBuilder[subsystems.ParametrizedSubsystem](subsystems.Pkcs11)
		pkcs11SubsystemBuilder.Prepare(map[string]any{"hsmModulePath": hsmModulePath})
		pkcs11Subsystem, err := pkcs11SubsystemBuilder.Run(*standardDockerPorts)
		if err != nil {
			log.Fatalf("could not launch SoftHSM: %s", err)
		}

		pkcs11Cfg = pkcs11Subsystem.Config.(cconfig.CryptoEngineConfig)

	}

	var azureBaseCryptoEngine cconfig.CryptoEngineConfig
	if _, ok := cryptoengineOptionsMap[AzureKeyVaultSecrets]; ok {
		fmt.Println(">> launching docker: Azure (Key Vault) ...")
		azureSubsystem, err := subsystems.GetSubsystemBuilder[subsystems.Subsystem](subsystems.Azure).Run(*standardDockerPorts)
		if err != nil {
			log.Fatalf("could not launch Azure Key Vault: %s", err)
		}

		azureBaseCryptoEngine = azureSubsystem.Config.(cconfig.CryptoEngineConfig)
	}

	fmt.Println("Async Messaging Engine")
	adminPort := 0
	eventBus := cconfig.EventBusEngine{
		LogLevel: cconfig.Trace,
		Enabled:  false,
		Provider: cconfig.Amqp,
		Config:   make(map[string]any),
	}

	dlqEventBus := eventBus

	if !*disableEventbus && *useInMemoryEventbus {
		fmt.Println(">> using in-memory eventbus (no RabbitMQ required) ...")
		eventBus = cconfig.EventBusEngine{
			LogLevel: cconfig.Trace,
			Enabled:  true,
			Provider: "inmemory", // Custom provider for monolithic
			Config:   make(map[string]any),
		}

		dlqEventBus = eventBus
		dlqEventBus.Config = make(map[string]any)

		fmt.Println(" 	-- inmemory eventbus: ephemeral GoChannel pub/sub")
	} else if !*disableEventbus && !*useAwsEventbus {
		fmt.Println(">> launching docker: RabbitMQ ...")
		rabbitmqSubsystem, err := subsystems.GetSubsystemBuilder[subsystems.Subsystem](subsystems.RabbitMQ).Run(*standardDockerPorts)
		if err != nil {
			log.Fatalf("could not launch RabbitMQ: %s", err)
		}

		eventBus = rabbitmqSubsystem.Config.(cconfig.EventBusEngine)
		// make a copy for DLQ using deep copy

		adminPort = (*rabbitmqSubsystem.Extra)["adminPort"].(int)
		basicAuth := eventBus.Config["basic_auth"].(map[string]any)

		dlqEventBus = eventBus
		dlqEventBus.Config = deepCopy(eventBus.Config)
		dlqEventBus.Config["exchange"] = "lamassu-dlq"

		fmt.Printf(" 	-- rabbitmq UI port: %d\n", adminPort)
		fmt.Printf(" 	-- rabbitmq amqp port: %d\n", eventBus.Config["port"].(int))
		fmt.Printf(" 	-- rabbitmq user: %s\n", basicAuth["username"].(string))
		fmt.Printf(" 	-- rabbitmq pass: %s\n", basicAuth["password"].(cconfig.Password))
	} else if !*disableEventbus && *useAwsEventbus {
		fmt.Println(">> using AWS Eventbus")
		internalConfig := awsBaseCryptoEngine.Config

		eventBus = cconfig.EventBusEngine{
			LogLevel: cconfig.Trace,
			Enabled:  true,
			Provider: cconfig.AWSSqsSns,
			Config:   internalConfig,
		}
	}

	var uiPort int
	var wfxNorthPort int
	var wfxSouthPort int
	fmt.Printf(">> UI Enabled : %v\n", !*disableUI)

	cloudConnectors := "[]"
	if *awsIoTManagerID != "" {
		cloudConnectors = fmt.Sprintf("[\"aws.%s\"]", *awsIoTManagerID)
	}

	if !*disableUI {
		containerCleanup, container, _, err := dockerrunner.RunDocker(
			"ghcr.io/lamassuiot/lamassu-ui",
			dockertest.WithTag("latest"),
			dockertest.WithEnv([]string{"OIDC_ENABLED=false", "UI_FOOTER_ENABLED=false", "LAMASSU_API=https://localhost:8443/api", "CLOUD_CONNECTORS=" + cloudConnectors}),
			dockertest.WithLabels(map[string]string{
				"group": "lamassuiot-monolithic",
			}),
			dockertest.WithHostConfig(func(hc *mobycontainer.HostConfig) {
				hc.AutoRemove = true
			}),
		)

		uiPort, _ = strconv.Atoi(container.GetPort("80/tcp"))

		if err != nil {
			containerCleanup()
			log.Fatalf("could not launch ghcr.io/lamassuiot/lamassu-ui:latest: %s", err)
		}
	}

	if !*disableWFX {
		fmt.Println(">> launching docker: wfx ...")
		// wfx listens on the ports set by its image: the entrypoint passes
		// --mgmt-host=http://0.0.0.0:8081, which overrides WFX_MGMT_HOST, and the
		// southbound default is http://0.0.0.0:8080.
		wfxEnv := []string{
			"WFX_LOG_FORMAT=json",
			"WFX_LOG_LEVEL=debug",
		}
		if storageOption == PostgresStorage {
			wfxEnv = append(wfxEnv,
				"PGHOST=host.docker.internal",
				"PGPORT="+strconv.Itoa(storageConfig.Config["port"].(int)),
				"PGUSER="+storageConfig.Config["username"].(string),
				"PGPASSWORD="+string(storageConfig.Config["password"].(cconfig.Password)),
				"PGDATABASE=wfx",
				"WFX_STORAGE=postgres",
			)
		} else {
			// wfx has no Oracle backend: keep its workflows in in-memory SQLite.
			wfxEnv = append(wfxEnv, "WFX_STORAGE=sqlite")
		}

		wfxCleanup, wfxContainer, _, err := dockerrunner.RunDocker("ghcr.io/siemens/wfx",
			dockertest.WithTag("latest"),
			dockertest.WithContainerConfig(func(cfg *mobycontainer.Config) {
				cfg.ExposedPorts = network.PortSet{
					network.MustParsePort(wfxSouthContainerPort): struct{}{},
					network.MustParsePort(wfxNorthContainerPort): struct{}{},
				}
			}),
			dockertest.WithEnv(wfxEnv),
			dockertest.WithLabels(map[string]string{
				"group": "lamassuiot-monolithic",
			}),
			dockertest.WithHostConfig(func(hc *mobycontainer.HostConfig) {
				hc.AutoRemove = true
				hc.ExtraHosts = []string{"host.docker.internal:host-gateway"}
			}),
		)
		if err != nil {
			if wfxCleanup != nil {
				wfxCleanup()
			}
			log.Fatalf("could not launch wfx: %s", err)
		}

		wfxNorthPort, _ = strconv.Atoi(wfxContainer.GetPort(wfxNorthContainerPort))
		wfxSouthPort, _ = strconv.Atoi(wfxContainer.GetPort(wfxSouthContainerPort))
		fmt.Printf(" \t-- wfx north port: %d\n", wfxNorthPort)
		fmt.Printf(" \t-- wfx south port: %d\n", wfxSouthPort)
	}

	fmt.Println("========== READY TO LAUNCH MONOLITHIC PKI ==========")

	cryptoEnginesConfig := config.CryptoEngines{
		LogLevel: cconfig.Info,
	}

	cryptoEngines := []cconfig.CryptoEngineConfig{}

	if _, ok := cryptoengineOptionsMap[Vault]; ok {
		vaultCryptoEngine.ID = "dockertest-hcpvault-kvv2"
		cryptoEnginesConfig.DefaultEngine = vaultCryptoEngine.ID
		cryptoEngines = append(cryptoEngines, vaultCryptoEngine)
	}

	if _, ok := cryptoengineOptionsMap[AwsKms]; ok {
		kmsCryptoEngine := cconfig.CryptoEngineConfig{
			ID:       "dockertest-localstack-kms",
			Metadata: make(map[string]any),
			Type:     cconfig.AWSKMSProvider,
			Config:   awsBaseCryptoEngine.Config,
		}
		cryptoEnginesConfig.DefaultEngine = kmsCryptoEngine.ID
		cryptoEngines = append(cryptoEngines, kmsCryptoEngine)
	}

	if _, ok := cryptoengineOptionsMap[AwsSecretsManager]; ok {
		secretsManagerCryptoEngine := cconfig.CryptoEngineConfig{
			ID:       "dockertest-localstack-smngr",
			Metadata: make(map[string]any),
			Type:     cconfig.AWSSecretsManagerProvider,
			Config:   awsBaseCryptoEngine.Config,
		}
		cryptoEnginesConfig.DefaultEngine = secretsManagerCryptoEngine.ID
		cryptoEngines = append(cryptoEngines, secretsManagerCryptoEngine)
	}

	if _, ok := cryptoengineOptionsMap[Filesystem]; ok {
		engineId := "filesystem-test-1"
		cryptoEngines = append(cryptoEngines, cconfig.CryptoEngineConfig{
			ID:       engineId,
			Metadata: make(map[string]any),
			Type:     cconfig.FilesystemProvider,
			Config: map[string]any{
				"storage_directory": "/tmp/gotest",
			},
		})
		cryptoEnginesConfig.DefaultEngine = engineId
	}

	if _, ok := cryptoengineOptionsMap[Pkcs11]; ok {
		pkcs11Cfg.ID = "pkcs11-1"
		cryptoEnginesConfig.DefaultEngine = pkcs11Cfg.ID
		cryptoEngines = append(cryptoEngines, pkcs11Cfg)
	}

	if _, ok := cryptoengineOptionsMap[AzureKeyVaultSecrets]; ok {
		azureSecretsEngine := cconfig.CryptoEngineConfig{
			ID:       "azure-keyvault-secrets-1",
			Metadata: make(map[string]any),
			Type:     cconfig.AzureKeyVaultSecretsProvider,
			Config:   azureBaseCryptoEngine.Config,
		}
		cryptoEnginesConfig.DefaultEngine = azureSecretsEngine.ID
		cryptoEngines = append(cryptoEngines, azureSecretsEngine)
	}

	cryptoEnginesConfig.CryptoEngines = cryptoEngines

	pluglableStorageConfig := &storageConfig

	conf := pkg.MonolithicConfig{
		OtelConfig: cconfig.OTELConfig{
			Metrics: cconfig.OTELMetricsConfig{Enabled: false},
			Traces:  cconfig.OTELTracesConfig{Enabled: false},
			Logging: cconfig.OTELLoggingConfig{Enabled: false},
		},
		Logs:                  cconfig.Logging{Level: cconfig.Debug},
		UIPort:                uiPort,
		WfxNorthPort:          wfxNorthPort,
		WfxSouthPort:          wfxSouthPort,
		VAStorageDir:          "/tmp/lamassuiot/va",
		SubscriberEventBus:    eventBus,
		SubscriberDLQEventBus: dlqEventBus,
		PublisherEventBus:     eventBus,
		Domains:               []string{"dev.lamassu.test", "localhost"},
		GatewayPortHttps:      8443,
		GatewayPortHttp:       8080,
		AssemblyMode:          pkg.Http,
		CryptoEngines:         cryptoEnginesConfig.CryptoEngines,
		Monitoring: cconfig.MonitoringJob{
			Enabled:   !*disableMonitor,
			Frequency: "2m",
		},
		Storage:            *pluglableStorageConfig,
		PopulateSampleData: *sampleData,
		SSEEnabled:         !*disableSSE,
		AuthzProxyPrefixes: splitCommaSeparated(*authzProxyPrefixes),
		AuthzConfig:        buildAuthzConfig(*enableAuthz, storageConfig, eventBus, dlqEventBus, *authzSchema, *authzPkiSchema, *authzPreloadDir, *authzBootstrapJSON, *authzHTTPSchemas),
		AWSIoTManager: pkg.MonolithicAWSIoTManagerConfig{
			Enabled:     *awsIoTManager,
			ConnectorID: fmt.Sprintf("aws.%s", *awsIoTManagerID),
			AWSSDKConfig: laws.AWSSDKConfig{
				AWSAuthenticationMethod: laws.Static,
				AccessKeyID:             *awsIoTManagerAKID,
				SecretAccessKey:         cconfig.Password(*awsIoTManagerSAK),
				SessionToken:            cconfig.Password(*awsIoTManagerST),
				Region:                  *awsIoTManagerRegion,
			},
		},
	}

	_, _, err = pkg.RunMonolithicLamassuPKI(conf)
	if err != nil {
		fmt.Println("could not start monolithic PKI. Shuting down: ", err)
		panic(err)
	}

	fmt.Print(lamassuLogo)
	fmt.Print(readyToPKI)

	http.DefaultClient.Transport = &http.Transport{
		TLSClientConfig: &tls.Config{
			InsecureSkipVerify: true,
		},
	}

	http.DefaultClient = sdk.HttpClientWithCustomHeaders(http.DefaultClient, "X-Principal-ID", "admin-mode")

	// Populate sample data if enabled
	if *sampleData {
		logger := chelpers.SetupLogger(cconfig.Info, "SampleData", "Populator")
		// Use the internal HTTP ports since services are behind the gateway
		// We'll construct URLs using the gateway
		kmsServiceURL := fmt.Sprintf("http://127.0.0.1:%d/api/kms", conf.GatewayPortHttp)
		caServiceURL := fmt.Sprintf("http://127.0.0.1:%d/api/ca", conf.GatewayPortHttp)
		dmsServiceURL := fmt.Sprintf("http://127.0.0.1:%d/api/dmsmanager", conf.GatewayPortHttp)
		deviceServiceURL := fmt.Sprintf("http://127.0.0.1:%d/api/devmanager", conf.GatewayPortHttp)

		err := sampledata.PopulateSampleData(context.Background(), logger, kmsServiceURL, caServiceURL, dmsServiceURL, deviceServiceURL)
		if err != nil {
			fmt.Printf("Warning: Failed to populate sample data: %v\n", err)
		}
	}

	forever := make(chan struct{})
	<-forever

}

func parseCryptoEngineOptions(options string) (map[CryptoEngineOption]struct{}, error) {
	if options == "" {
		return nil, nil
	}
	// lowercase the options
	options = strings.ToLower(options)

	opts := make(map[CryptoEngineOption]struct{})
	for opt := range strings.SplitSeq(options, ",") {
		switch CryptoEngineOption(opt) {
		case AwsSecretsManager, AwsKms, Vault, Pkcs11, Filesystem, AzureKeyVaultSecrets:
			opts[CryptoEngineOption(opt)] = struct{}{}
		default:
			return nil, fmt.Errorf("invalid crypto engine option: %s", opt)
		}
	}
	return opts, nil
}

// storageSubsystemFor returns the storage subsystem registered for option,
// or an error explaining why this build does not include it.
func storageSubsystemFor(option StorageOption) (subsystems.StorageSubsystem, error) {
	storageSubsystem, ok := subsystems.LookupSubsystemBuilder[subsystems.StorageSubsystem](option.subsystem())
	if !ok {
		if err := edition.EnterpriseOnlyError("storage", string(option)); err != nil {
			return nil, err
		}
		return nil, fmt.Errorf("storage subsystem %q is not registered", option)
	}
	return storageSubsystem, nil
}

func parseStorageOption(option string) (StorageOption, error) {
	switch opt := StorageOption(strings.ToLower(strings.TrimSpace(option))); opt {
	case "", PostgresStorage:
		return PostgresStorage, nil
	case OracleStorage:
		return OracleStorage, nil
	default:
		return "", fmt.Errorf("invalid storage option %q (supported: postgres, oracle)", option)
	}
}

func printWColor(str string, fg, bg color.Attribute) {
	color.Set(fg)
	color.Set(bg)
	fmt.Println(str)
	color.Unset()
}

func deepCopy(src map[string]any) map[string]any {
	if src == nil {
		return nil
	}
	dst := make(map[string]any, len(src))
	maps.Copy(dst, src)
	return dst
}

func splitCommaSeparated(value string) []string {
	out := []string{}
	for item := range strings.SplitSeq(value, ",") {
		if item = strings.TrimSpace(item); item != "" {
			out = append(out, item)
		}
	}
	return out
}

func buildAuthzConfig(enabled bool, storageConfig cconfig.PluggableStorageEngine, publisherEventBus, dlqEventBus cconfig.EventBusEngine, authzSchema, pkiSchema, preloadDir, bootstrapJSON, httpSchemas string) *authzconfig.AuthzConfig {
	if !enabled {
		return nil
	}

	// Silently ignore preload dir if it doesn't exist
	if preloadDir != "" {
		if _, err := os.Stat(preloadDir); os.IsNotExist(err) {
			fmt.Printf(">> authz: preload directory %q not found, skipping preload\n", preloadDir)
			preloadDir = ""
		}
	}

	var bootstrap []authzconfig.BootstrapEntry
	if bootstrapJSON != "" {
		if err := json.Unmarshal([]byte(bootstrapJSON), &bootstrap); err != nil {
			fmt.Printf(">> authz: invalid --authz-bootstrap JSON: %v\n", err)
			bootstrap = nil
		} else {
			fmt.Printf(">> authz: loaded %d bootstrap entries from flag\n", len(bootstrap))
		}
	}

	authzDB := storageConfig
	authzDB.Config = deepCopy(storageConfig.Config)
	pkiDB := storageConfig
	pkiDB.Config = deepCopy(storageConfig.Config)

	// The monolithic Postgres container uses a single database ("pki") with per-service
	// PostgreSQL schemas inside it, so each authz connection needs its database + schema.
	// Oracle keeps every table in the connected user's schema and needs no override.
	if storageConfig.Provider != cconfig.Oracle {
		authzDB.Config["database"] = "pki"
		authzDB.Config["schema"] = "authz"
		pkiDB.Config["database"] = "pki"
		pkiDB.Config["schema"] = "ca"
	}

	return &authzconfig.AuthzConfig{
		// Development/testing has no JWKS endpoint, so OIDC signatures are not verified.
		InsecureSkipJWTVerify: true,
		Logs:                  cconfig.Logging{Level: cconfig.Debug},
		Server: cconfig.HttpServer{
			LogLevel:      cconfig.Debug,
			Port:          0,
			ListenAddress: "0.0.0.0",
			Protocol:      cconfig.HTTP,
		},
		AuthzDB: authzDB,
		Schemas: map[string]string{
			"authz": authzSchema,
			"pki":   pkiSchema,
		},
		Credentials: map[string]cconfig.PluggableStorageEngine{
			"authz": authzDB,
			"pki":   pkiDB,
		},
		HTTPSchemas: func() []string {
			var out []string
			for p := range strings.SplitSeq(httpSchemas, ",") {
				if p = strings.TrimSpace(p); p != "" {
					out = append(out, p)
				}
			}
			return out
		}(),
		PublisherEventBus: publisherEventBus,
		PreloadDir:        preloadDir,
		Bootstrap:         bootstrap,
	}
}
