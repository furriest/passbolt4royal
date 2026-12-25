// keyowner изображает другую версию программы: своя подпись, свои записи.
package main

import (
	"fmt"
	"os"

	"github.com/keybase/go-keychain"
)

func main() {
	it := keychain.NewItem()
	it.SetSecClass(keychain.SecClassGenericPassword)
	it.SetService("passbolt4royal")
	it.SetAccount(os.Args[2])
	var err error
	if os.Args[1] == "add" {
		it.SetData([]byte("старый"))
		err = keychain.AddItem(it)
	} else {
		err = keychain.DeleteItem(it)
	}
	if err != nil {
		fmt.Println(err)
		os.Exit(1)
	}
}
