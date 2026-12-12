use arkhe_cli_tui::data::MockDataSource;
use arkhe_cli_tui::runner;

fn main() -> std::io::Result<()> {
    let data = MockDataSource::demo();
    runner::run(&data)
}
