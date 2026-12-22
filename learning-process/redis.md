# Redis

Redis is an in-memory data structure store used as a database, cache, message broker, and streaming engine. It is a NoSQL database known as key/value stores, where unique keys map to values of various data types.

Redis gives a set of data types, including Strings, Lists, Sets, Hashes, Sorted Sets, Streams, JSON, Vector sets.

## It is used for
- caching : store frequently accessed data in memory to reduce database load and speed up response times
- session management
- leaderboards and ranking : using sorted sets
- Real-time analytics
- Pub/Sub messaging
- Rate limiting
- Queues and background jobs
- GenAI and vector search

## Some commands
- `redis-cli` to connect to the server
- `SET myname "Zayd"` -> store a name in a Redis String and associate it with the key "myname"
- `GET myname` -> retrieves the value of the key
- `-h` : hostname
- `-p` : server port
- `-a` : password
- `-s` : server socket
- `--user username` : specify username
- `--pass password` : specify password
- `--askpass` : force input of password
- `RENAME my:key my:newkey`
- `select` : select the desired database in Redis
- `keys *` : retrieves all keys
