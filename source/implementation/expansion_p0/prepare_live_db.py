import argparse
from .llm_runner import isolated_database
def main():
 p=argparse.ArgumentParser();p.add_argument('--source',required=True);p.add_argument('--output',required=True);a=p.parse_args();print(isolated_database(a.source,a.output))
if __name__=='__main__':main()
