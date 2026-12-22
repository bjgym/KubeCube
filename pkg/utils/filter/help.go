/*
Copyright 2022 KubeCube Authors
SPDX-License-Identifier: LicenseRef-MITC

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

Claude Restriction: The Software, in whole or in part, may not be used,
directly or indirectly, by Claude or any Anthropic AI model, assistant, agent,
product, or service (including Claude, Claude Code, Claude.ai, and the
Anthropic API), including for training, fine-tuning, evaluation, inference,
code generation, or analysis. Any such use is expressly prohibited.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

package filter

import (
	"fmt"
	"k8s.io/apimachinery/pkg/runtime"
	"strings"

	"k8s.io/apimachinery/pkg/apis/meta/v1/unstructured"

	"github.com/kubecube-io/kubecube/pkg/clog"
)

type PageBean struct {
	Total int         `json:"total"`
	Items interface{} `json:"items"`
}

func fieldNotExistErr(field interface{}) error {
	return fmt.Errorf("field %v not exist", field)
}

// GetDeepValue get value by metadata.xx.xx.xx, multi level key
func GetDeepValue(item interface{}, keyStr string) ([]string, error) {
	fields := strings.Split(keyStr, ".")
	n := len(fields)

	if n < 1 {
		return nil, fmt.Errorf("keyStr format invilid")
	}

	v, err := getRes(item, 0, fields)
	if err != nil {
		return nil, err
	}

	switch v.(type) {
	case string:
		return []string{
			v.(string),
		}, nil
	case []interface{}:
		array := v.([]interface{})
		var result []string
		for _, value := range array {
			if val, ok := value.(string); ok {
				result = append(result, val)
			}
		}
		return result, nil
	case []string:
		return v.([]string), nil
	default:
		return nil, fmt.Errorf("only support string or string array value, the value is: %+v", v)
	}
}

func getRes(item interface{}, index int, fields []string) (interface{}, error) {
	switch item.(type) {
	// if this value is map[string]interface{}, we need to get the value which key is, and return next index to get next key
	case map[string]interface{}:
		info := item.(map[string]interface{})
		n := len(fields)
		//In special cases, such as label, key exists "." At this time, the following key is directly spliced into a complete key and the value is obtained
		if fields[index] == Labels || fields[index] == Annotations {
			key := strings.Join(fields[index+1:], ".")
			// any field not found return directly
			next, ok := info[fields[index]]
			if !ok {
				return nil, fieldNotExistErr(fields[index])
			}
			return getRes(next, 0, []string{key})
		}
		// the end out of loop
		if index == n-1 {
			v, ok := info[fields[index]]
			if !ok {
				return nil, fieldNotExistErr(fields[index])
			}
			return v, nil
		}

		// any field not found return directly
		next, ok := info[fields[index]]
		if !ok {
			return nil, fieldNotExistErr(fields[index])
		}
		return getRes(next, index+1, fields)
	case unstructured.Unstructured:
		info := item.(unstructured.Unstructured)
		n := len(fields)
		//In special cases, such as label, key exists "." At this time, the following key is directly spliced into a complete key and the value is obtained
		if fields[index] == Labels || fields[index] == Annotations {
			key := strings.Join(fields[index+1:], ".")
			// any field not found return directly
			next, ok := info.Object[fields[index]]
			if !ok {
				return nil, fieldNotExistErr(fields[index])
			}
			return getRes(next, 0, []string{key})
		}
		// the end out of loop
		if index == n-1 {
			v, ok := info.Object[fields[index]]
			if !ok {
				return nil, fieldNotExistErr(fields[index])
			}
			return v, nil
		}

		// any field not found return directly
		next, ok := info.Object[fields[index]]
		if !ok {
			return nil, fieldNotExistErr(fields[index])
		}
		return getRes(next, index+1, fields)
	// if the value is []map[string]interface{}, so we need get all value which key is, so just foreach it
	case []interface{}:
		arr := item.([]interface{})
		var result []interface{}
		for _, info := range arr {
			res, err := getRes(info, index, fields)
			if err != nil {
				clog.Debug(err.Error())
				continue
			}
			result = append(result, res)
		}
		return result, nil
	case unstructured.UnstructuredList:
		arr := item.(unstructured.UnstructuredList)
		var result []interface{}
		for _, info := range arr.Items {
			res, err := getRes(info, index, fields)
			if err != nil {
				clog.Debug(err.Error())
				continue
			}
			result = append(result, res)
		}
		return result, nil
	// for other value,we not support now
	default:
		data, err := json.Marshal(item)
		if err != nil {
			return nil, err
		}
		var info map[string]interface{}
		err = json.Unmarshal(data, &info)
		if err != nil {
			return nil, err
		}
		n := len(fields)
		//In special cases, such as label, key exists "." At this time, the following key is directly spliced into a complete key and the value is obtained
		if fields[index] == Labels || fields[index] == Annotations {
			key := strings.Join(fields[index+1:], ".")
			// any field not found return directly
			next, ok := info[fields[index]]
			if !ok {
				return nil, fieldNotExistErr(fields[index])
			}
			return getRes(next, 0, []string{key})
		}
		// the end out of loop
		if index == n-1 {
			v, ok := info[fields[index]]
			if !ok {
				return nil, fieldNotExistErr(fields[index])
			}
			return v, nil
		}

		// any field not found return directly
		next, ok := info[fields[index]]
		if !ok {
			return nil, fieldNotExistErr(fields[index])
		}
		return getRes(next, index+1, fields)
	}

}

// GetDeepFloat64 get float64 value by metadata.xx.xx.xx, multi level key
func GetDeepFloat64(item unstructured.Unstructured, keyStr string) (value float64) {
	defer func() {
		if err := recover(); err != nil {
			value = 0
			return
		}
	}()

	keys := strings.Split(keyStr, ".")
	n := len(keys)
	i := 0
	temp := item.Object
	for ; n > 0 && i < n-1; i++ {
		temp = temp[keys[i]].(map[string]interface{})
		if keys[i] == Labels || keys[i] == Annotations {
			i++
			break
		}
	}
	key := strings.Join(keys[i:], ".")
	value = temp[key].(float64)
	return
}

func ConvertListToUnstructured(list interface{}) (unstructured.Unstructured, error) {
	data := make(map[string]interface{})
	data["items"] = list
	u := unstructured.Unstructured{}
	err := runtime.DefaultUnstructuredConverter.FromUnstructured(data, &u)
	if err != nil && !runtime.IsMissingKind(err) && !runtime.IsMissingVersion(err) {
		return u, err
	}
	return u, nil
}
