package ssmenv

import (
	"context"
	"errors"
	"os"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/ssm"
	"github.com/aws/aws-sdk-go-v2/service/ssm/types"
)

type lookup func(*ssm.GetParametersByPathInput) (*ssm.GetParametersByPathOutput, error)

func (f lookup) GetParametersByPath(_ context.Context, in *ssm.GetParametersByPathInput, _ ...func(*ssm.Options)) (*ssm.GetParametersByPathOutput, error) {
	return f(in)
}

func TestLoadPath(t *testing.T) {
	const path = "/application/test"
	const key = "TAMAGO_SSM_TEST"
	for _, tc := range []string{"success", "failure", "nested", "empty"} {
		t.Run(tc, func(t *testing.T) {
			t.Setenv(key, "original")
			param := types.Parameter{Name: aws.String(path + "/" + key), Value: aws.String("value with = and spaces")}
			count, err := loadPath(context.Background(), lookup(func(in *ssm.GetParametersByPathInput) (*ssm.GetParametersByPathOutput, error) {
				if aws.ToString(in.Path) != path || !aws.ToBool(in.WithDecryption) || aws.ToBool(in.Recursive) {
					t.Fatal("wrong request scope or decryption")
				}
				if tc == "empty" {
					return &ssm.GetParametersByPathOutput{}, nil
				}
				if in.NextToken == nil {
					return &ssm.GetParametersByPathOutput{Parameters: []types.Parameter{param}, NextToken: aws.String("next")}, nil
				}
				if aws.ToString(in.NextToken) != "next" {
					t.Fatal("lost pagination token")
				}
				switch tc {
				case "failure":
					return nil, errors.New("unavailable")
				case "nested":
					param.Name = aws.String(path + "/nested/" + key)
					return &ssm.GetParametersByPathOutput{Parameters: []types.Parameter{param}}, nil
				}
				return &ssm.GetParametersByPathOutput{}, nil
			}), path)
			if tc == "success" {
				if err != nil || count != 1 || os.Getenv(key) != *param.Value {
					t.Fatal("expected complete environment", count, err)
				}
			} else if err == nil || count != 0 || os.Getenv(key) != "original" {
				t.Fatal("applied incomplete environment")
			}
		})
	}
}
