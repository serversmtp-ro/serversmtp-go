# ServerSMTP Go SDK (`serversmtp-go`)

SDK oficial Go (fără dependențe externe, `go >= 1.21`) pentru [ServerSMTP.ro](https://serversmtp.ro).

```bash
go get github.com/serversmtp-ro/serversmtp-go
```

```go
client := serversmtp.NewClient(os.Getenv("SERVERSMTP_API_KEY"))

res, err := client.Send(ctx, serversmtp.EmailRequest{
    From:    "Magazin <comenzi@magazin.ro>",
    To:      []string{"client@exemplu.ro"},
    Subject: "Comanda #1042 a fost confirmată",
    HTML:    "<p>Mulțumim pentru comandă!</p>",
}, "comanda-1042")
```
