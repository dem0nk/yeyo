# Keyboard shortcuts

Keys in the [live view](../guide/live-view.md).

## Live view

| Key                    | Action                                              |
|------------------------|-----------------------------------------------------|
| `q`, `Esc`, `Ctrl+C`   | Quit                                                |
| `/`                    | Edit the display filter                             |
| `Tab`                  | Switch between the stream and the packet list       |
| `Enter`                | Show the details of the selected or newest packet   |
| `space`                | Pause or resume; packets are counted while paused   |
| `c`                    | Clear the stream box                                |
| `f`                    | Open the conversation picker, or stop following     |
| `w`                    | Open the keyword list                               |
| `↑` / `k`              | Scroll up one row                                   |
| `↓` / `j`              | Scroll down one row                                 |
| `PgUp`                 | Scroll up one page                                  |
| `PgDn`                 | Scroll down one page                                |
| `Home` / `g`           | Jump to the oldest text                             |
| `End` / `G`            | Back to live, the newest text                       |

The last six rows scroll the stream. `Esc` in the packet list goes back to the stream
instead of quitting.

## Packet list

After `Tab`:

| Key                    | Action                                              |
|------------------------|-----------------------------------------------------|
| `↑` / `k`              | Select the packet above                             |
| `↓` / `j`              | Select the packet below; past the newest is live    |
| `PgUp` / `PgDn`        | Move a page                                         |
| `Home` / `g`           | The oldest packet kept                              |
| `End` / `G`            | Back to live, the newest packet                     |
| `Enter`                | Show the packet's details                           |
| `Tab`                  | Back to the stream, keeping the selection           |
| `Esc`                  | Back to the stream, live                            |

## Packet details

| Key                    | Action                                              |
|------------------------|-----------------------------------------------------|
| `←` `→` / `h` `l`      | Previous or next packet                             |
| `↑` `↓` / `k` `j`      | Scroll                                              |
| `PgUp` / `PgDn`        | Scroll a page                                       |
| `Home` `g` / `End` `G` | First or last row                                   |
| `Enter` / `Esc`        | Close                                               |
| `q`                    | Quit                                                |

## Filter prompt

After `/`:

| Key                    | Action                                              |
|------------------------|-----------------------------------------------------|
| `Enter`                | Apply the filter; an empty one shows every packet   |
| `Esc`                  | Cancel and keep the old filter                      |
| `Ctrl+U`               | Clear the line                                      |
| `←` `→` `Home` `End`   | Move the cursor                                     |

## Conversation picker

| Key                    | Action                                              |
|------------------------|-----------------------------------------------------|
| `↑` / `k`              | Move up                                             |
| `↓` / `j`              | Move down                                           |
| `Enter`                | Follow the selected connection                      |
| `s`                    | Follow the selected server, across all client ports |
| `Esc` / `f`            | Close the picker                                    |

## Keyword list

| Key                    | Action                                              |
|------------------------|-----------------------------------------------------|
| `↑` / `k`              | Move up                                             |
| `↓` / `j`              | Move down                                           |
| `PgUp` / `PgDn`        | Move a page                                         |
| `Home` / `g`           | First keyword                                       |
| `End` / `G`            | Last keyword                                        |
| `w` / `Esc`            | Close the list                                      |
| `q`                    | Quit                                                |
