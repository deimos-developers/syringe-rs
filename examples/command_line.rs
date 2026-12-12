//! Show how the loader separates its own flags from game arguments.
//!
//! With no arguments the example walks a few fixed command lines so the
//! behaviour is visible without a game directory; with arguments it parses the
//! real command line exactly as the loader does.

use syringe_rs::support::{CommandLine, parse_command_line};

fn demo() {
    let cases: &[&[&str]] = &[
        // Loader flags, then the executable, then game arguments.
        &[
            "--detach",
            "-i=hook.dll",
            "gamemd.exe",
            "--args=-speedcontrol",
        ],
        // Game arguments may come first when the executable is last.
        &["--args=-speedcontrol", "gamemd.exe"],
        // Everything after the executable goes to the loader, even `-i=...`.
        &["gamemd.exe", "-i=hook.dll", "--detach"],
    ];

    for case in cases {
        let args: Vec<String> = case.iter().map(|arg| arg.to_string()).collect();
        match parse_command_line(&args) {
            Ok(CommandLine {
                executable_name,
                syringe_arguments,
                game_arguments,
            }) => println!(
                "{case:?}\n  -> exe={executable_name:?} loader={syringe_arguments:?} game={game_arguments:?}"
            ),
            Err(error) => println!("{case:?}\n  -> error: {error}"),
        }
    }

    // The executable is required.
    assert!(parse_command_line(&[]).is_err());
    assert!(parse_command_line(&["--detach".to_string()]).is_err());
}

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();

    if args.is_empty() {
        demo();
        return;
    }

    match parse_command_line(&args) {
        Ok(command) => {
            println!("executable: {}", command.executable_name);
            println!("loader flags: {:?}", command.syringe_arguments);
            println!("game arguments: {}", command.game_arguments);
        }
        Err(error) => {
            eprintln!("{error}");
            println!("usage: command_line <exe> [-i=dll] [--detach] [--args=...]");
            std::process::exit(2);
        }
    }
}
