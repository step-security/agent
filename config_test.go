package main

import (
	"reflect"
	"testing"
)

func Test_config_init(t *testing.T) {

	type args struct {
		configFilePath string
	}
	tests := []struct {
		name    string
		args    args
		wantErr bool
	}{
		{name: "config not found",
			args: args{
				configFilePath: "./testfiles/nosuchfile.json",
			},
			wantErr: true},
		{name: "valid config",
			args: args{
				configFilePath: "./testfiles/agent.json",
			},
			wantErr: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			c := &config{}
			if err := c.init(tt.args.configFilePath); (err != nil) != tt.wantErr {
				t.Errorf("config.init() error = %v, wantErr %v", err, tt.wantErr)
			}
		})
	}
}

func Test_parseEndpoints(t *testing.T) {
	type args struct {
		allowedEndpoints string
	}

	wantEndpoints := make(map[string][]Endpoint)
	wantEndpoints["proxy.golang.org."] = append(wantEndpoints["proxy.golang.org."], Endpoint{"proxy.golang.org.", 443})
	wantEndpoints["api.github.com."] = append(wantEndpoints["api.github.com."], Endpoint{"api.github.com.", 443})

	tests := []struct {
		name string
		args args
		want map[string][]Endpoint
	}{
		{name: "endpoints with and without port",
			args: args{allowedEndpoints: "proxy.golang.org:443 api.github.com"},
			want: wantEndpoints,
		},
		{name: "newline separated endpoints (YAML literal block)",
			args: args{allowedEndpoints: "proxy.golang.org:443\napi.github.com\n"},
			want: wantEndpoints,
		},
		{name: "tab and repeated whitespace separated endpoints",
			args: args{allowedEndpoints: "  proxy.golang.org:443\t\r\n  api.github.com  "},
			want: wantEndpoints,
		},
		{name: "endpoint with invalid port is skipped",
			args: args{allowedEndpoints: "proxy.golang.org:443 bad.example.com:abc api.github.com"},
			want: wantEndpoints,
		},
		{name: "endpoints with out of range ports are skipped",
			args: args{allowedEndpoints: "zero.example.com:0 big.example.com:70000"},
			want: map[string][]Endpoint{},
		},
		{name: "empty input",
			args: args{allowedEndpoints: ""},
			want: map[string][]Endpoint{},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := parseEndpoints(tt.args.allowedEndpoints); !reflect.DeepEqual(got, tt.want) {
				t.Errorf("parseEndpoints() = %v, want %v", got, tt.want)
			}
		})
	}
}
