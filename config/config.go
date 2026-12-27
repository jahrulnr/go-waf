package config

import (
	"log"
	"os"

	"github.com/ilyakaznacheev/cleanenv"
)

type Config struct {
	ADDR string `env:"ADDR" env-default:":8080"`

	HOST              string `env:"HOST"`
	HOST_DESTINATION  string `env:"HOST_DESTINATION" env-default:"https://www.google.com"`
	IGNORE_SSL_VERIFY bool   `env:"IGNORE_SSL_VERIFY" env-default:"false"`

	// TRUSTED_PROXIES are the networks of your own proxies, whose X-Forwarded-For
	// says who the client is. CLOUDFLARE_DETECT recognises Cloudflare by its
	// addresses and takes the visitor from CF-Connecting-IP.
	TRUSTED_PROXIES   string `env:"TRUSTED_PROXIES" env-default:"127.0.0.0/8,::1/128,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,fc00::/7"`
	CLOUDFLARE_DETECT bool   `env:"CLOUDFLARE_DETECT" env-default:"true"`

	USE_SSL  bool   `env:"USE_SSL" env-default:"false"`
	SSL_CERT string `env:"SSL_CERT"`
	SSL_KEY  string `env:"SSL_KEY"`

	USE_RATELIMIT    bool `env:"USE_RATELIMIT" env-default:"false"`
	RATELIMIT_SECOND int  `env:"RATELIMIT_SECOND" env-default:"1"`
	RATELIMIT_MAX    uint `env:"RATELIMIT_MAX" env-default:"5"`

	USE_WAF            bool   `env:"USE_WAF" env-default:"true"`
	WAF_CONFIG         string `env:"WAF_CONFIG" env-default:"config/keywords.yml"`
	WAF_PROTECT_HEADER bool   `env:"WAF_PROTECT_HEADER" env-default:"true"`
	WAF_PROTECT_BODY   bool   `env:"WAF_PROTECT_BODY" env-default:"false"`

	// WAF_PROTECT_PHP checks how forms are built (names, parts), never their
	// values, to keep requests away from flaws in PHP itself. It works without
	// WAF_PROTECT_BODY.
	WAF_PROTECT_PHP bool `env:"WAF_PROTECT_PHP" env-default:"true"`

	// WAF_ENGINE: "score" weighs all evidence, "legacy" stops at the first
	// keyword like go-waf did before. WAF_MODE: "block" or "detect" (log only).
	WAF_ENGINE          string `env:"WAF_ENGINE" env-default:"score"`
	WAF_MODE            string `env:"WAF_MODE" env-default:"block"`
	WAF_SCORE_THRESHOLD int    `env:"WAF_SCORE_THRESHOLD" env-default:"5"`
	WAF_BODY_LIMIT      int64  `env:"WAF_BODY_LIMIT" env-default:"1048576"` // bytes of a body that are inspected

	// WAF_LEARN: "auto" excuses soft detections that are normal for the site,
	// "suggest" waits for the admin, "off" learns nothing.
	WAF_LEARN             string `env:"WAF_LEARN" env-default:"auto"`
	WAF_LEARN_FILE        string `env:"WAF_LEARN_FILE" env-default:"data/waf-learn.json"`
	WAF_LEARN_MIN_SOURCES int    `env:"WAF_LEARN_MIN_SOURCES" env-default:"3"`
	WAF_LEARN_MIN_HOURS   int    `env:"WAF_LEARN_MIN_HOURS" env-default:"24"`
	WAF_TRUSTED_IPS       string `env:"WAF_TRUSTED_IPS"` // networks of the admins; three detections from here are enough

	WAF_ADMIN_SOCKET string `env:"WAF_ADMIN_SOCKET" env-default:"data/waf.sock"` // for "go-waf waf"
	WAF_ADMIN_ADDR   string `env:"WAF_ADMIN_ADDR"`                               // for example 127.0.0.1:9090, needs WAF_ADMIN_TOKEN
	WAF_ADMIN_TOKEN  string `env:"WAF_ADMIN_TOKEN"`

	USE_CACHE             bool   `env:"USE_CACHE" env-default:"false"`
	CACHE_TTL             int    `env:"CACHE_TTL" env-default:"1209600"` // default 2 week
	CACHE_DRIVER          string `env:"CACHE_DRIVER" env-default:"memory"`
	CACHE_MAX_MB          int    `env:"CACHE_MAX_MB" env-default:"64"`         // size of the memory driver
	CACHE_REMOVE_METHOD   string `env:"CACHE_REMOVE_METHOD" env-default:"ban"` // example: curl -X BAN http://localhost:8080/blogs/?is_prefix=true
	CACHE_REMOVE_ALLOW_IP string `env:"CACHE_REMOVE_ALLOW_IP" env-default:"127.0.0.0/8,::1"`

	DETECT_DEVICE         bool `env:"DETECT_DEVICE" env-default:"true"`
	SPLIT_CACHE_BY_DEVICE bool `env:"SPLIT_CACHE_BY_DEVICE" env-default:"true"`

	REDIS_ADDR string `env:"REDIS_ADDR" env-default:"localhost:6379"`
	REDIS_SSL  bool   `env:"REDIS_SSL" env-default:"false"`
	REDIS_USER string `env:"REDIS_USER"`
	REDIS_PASS string `env:"REDIS_PASS"`
	REDIS_DB   int    `env:"REDIS_DB" env-default:"0"`

	ENABLE_GZIP             bool  `env:"ENABLE_GZIP" env-default:"false"`
	GZIP_COMPRESSION_LEVEL  int   `env:"GZIP_COMPRESSION_LEVEL" env-default:"6"`
	GZIP_MIN_CONTENT_LENGTH int64 `env:"GZIP_MIN_CONTENT_LENGTH" env-default:"1024"`

	// debug
	GIN_MODE  string `env:"GIN_MODE" env-default:"debug"`
	LOG_LEVEL string `env:"LOG_LEVEL" env-default:"debug"`
	LOG_FILE  string `env:"LOG_FILE"`
}

func Load() *Config {
	env := ".env"
	conf := Config{}

	report := func(err error) {
		if err != nil {
			log.Println("[Warn] config: ", err)
		}
	}

	err := cleanenv.ReadEnv(&conf)
	report(err)

	if _, err := os.Stat(env); err == nil {
		err := cleanenv.ReadConfig(env, &conf)
		report(err)
	}

	return &conf
}
