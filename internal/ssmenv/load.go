// Package ssmenv populates a guest service environment from EC2 Parameter Store.
package ssmenv

import (
	"context"
	"fmt"
	"os"
	"regexp"
	"strings"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials/ec2rolecreds"
	"github.com/aws/aws-sdk-go-v2/feature/ec2/imds"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
)

var serviceName = regexp.MustCompile(`^[A-Za-z0-9_.-]+$`)
var envName = regexp.MustCompile(`^[A-Za-z_][A-Za-z0-9_]*$`)

func Load(ctx context.Context, service string) (int, error) {
	if !serviceName.MatchString(service) || service == "." || service == ".." {
		return 0, fmt.Errorf("invalid SSM service name %q", service)
	}
	md := imds.New(imds.Options{EnableFallback: aws.FalseTernary})
	region, err := md.GetRegion(ctx, &imds.GetRegionInput{})
	if err != nil {
		return 0, fmt.Errorf("get instance region: %w", err)
	}
	role := ec2rolecreds.New(func(o *ec2rolecreds.Options) { o.Client = md })
	client := ssm.NewFromConfig(aws.Config{Region: region.Region, Credentials: aws.NewCredentialsCache(role)})
	return loadPath(ctx, client, "/application/"+service)
}

func loadPath(ctx context.Context, client ssm.GetParametersByPathAPIClient, path string) (int, error) {
	pages := ssm.NewGetParametersByPathPaginator(client, &ssm.GetParametersByPathInput{
		Path: aws.String(path), Recursive: aws.Bool(false), WithDecryption: aws.Bool(true),
	})
	values := make(map[string]string)
	for pages.HasMorePages() {
		page, err := pages.NextPage(ctx)
		if err != nil {
			return 0, fmt.Errorf("read %s: %w", path, err)
		}
		for _, p := range page.Parameters {
			key, ok := strings.CutPrefix(aws.ToString(p.Name), path+"/")
			if !ok || !envName.MatchString(key) || p.Value == nil || strings.IndexByte(*p.Value, 0) >= 0 {
				return 0, fmt.Errorf("invalid environment parameter %q", aws.ToString(p.Name))
			}
			if _, exists := values[key]; exists {
				return 0, fmt.Errorf("duplicate environment key %q", key)
			}
			values[key] = *p.Value
		}
	}
	if len(values) == 0 {
		return 0, fmt.Errorf("no parameters under %s", path)
	}
	for key, value := range values {
		if err := os.Setenv(key, value); err != nil {
			return 0, fmt.Errorf("set %s: %w", key, err)
		}
	}
	return len(values), nil
}
